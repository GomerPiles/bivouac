// Command bump-pins refreshes SHA-256-pinned upstream inputs in
// internal/pins/pins.json from official release metadata and checksum indexes.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/pins"
)

const (
	defaultPinsFile        = "internal/pins/pins.json"
	defaultGitHubAPI       = "https://api.github.com"
	defaultUbuntuBase      = "https://cloud-images.ubuntu.com"
	maxGitHubResponseBytes = 8 << 20
	maxUbuntuStreamsBytes  = 64 << 20
	maxChecksumsBytes      = 1 << 20
)

type change struct {
	name   string
	before string
	after  string
}

type updater struct {
	client       *http.Client
	githubAPI    string
	ubuntuBase   string
	githubToken  string
	streamsLimit int64
}

func main() {
	file := flag.String("file", defaultPinsFile, "path to pins.json")
	write := flag.Bool("write", false, "write updated pins.json in place")
	check := flag.Bool("check", false, "exit with code 2 when updates are available")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)

	u := updater{
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		githubAPI:   defaultGitHubAPI,
		ubuntuBase:  defaultUbuntuBase,
		githubToken: os.Getenv("GITHUB_TOKEN"),
	}
	changes, err := run(ctx, u, *file, *write, os.Stdout)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *check && len(changes) > 0 {
		os.Exit(2)
	}
}

func run(ctx context.Context, u updater, file string, write bool, out io.Writer) ([]change, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	current, err := pins.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", file, err)
	}
	updated, changes, warnings, err := u.refresh(ctx, current)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		_, _ = fmt.Fprintf(out, "warning: %s\n", w)
	}
	if len(changes) == 0 {
		_, _ = fmt.Fprintln(out, "All tracked upstream pins are up to date (vs_buildtools is manual).")
		return nil, nil
	}
	for _, c := range changes {
		_, _ = fmt.Fprintf(out, "%s: %s -> %s\n", c.name, c.before, c.after)
	}
	_, _ = fmt.Fprintln(out, "vs_buildtools: manual (unchanged)")
	if !write {
		return changes, nil
	}
	data, err := updated.Marshal()
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(file, data); err != nil {
		return nil, err
	}
	return changes, nil
}

func (u updater) refresh(ctx context.Context, cur pins.Manifest) (pins.Manifest, []change, []string, error) {
	next := cur
	var changes []change
	var warnings []string

	if arm, amd, err := u.latestUbuntuNoble(ctx); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("ubuntu noble: %w", err)
	} else {
		if arm != cur.UbuntuNobleARM64 {
			changes = append(changes, change{"ubuntu_noble_arm64", cur.UbuntuNobleARM64.Release, arm.Release})
			next.UbuntuNobleARM64 = arm
		}
		if amd != cur.UbuntuNobleAMD64 {
			changes = append(changes, change{"ubuntu_noble_amd64", cur.UbuntuNobleAMD64.Release, amd.Release})
			next.UbuntuNobleAMD64 = amd
		}
	}

	if runners, err := u.latestActionsRunners(ctx); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("actions/runner: %w", err)
	} else {
		if runners.LinuxARM64 != cur.ActionsRunner.LinuxARM64 {
			changes = append(changes, runnerChange("actions_runner.linux_arm64", cur.ActionsRunner.LinuxARM64, runners.LinuxARM64))
			next.ActionsRunner.LinuxARM64 = runners.LinuxARM64
		}
		if runners.LinuxX64 != cur.ActionsRunner.LinuxX64 {
			changes = append(changes, runnerChange("actions_runner.linux_x64", cur.ActionsRunner.LinuxX64, runners.LinuxX64))
			next.ActionsRunner.LinuxX64 = runners.LinuxX64
		}
		if runners.WinX64 != cur.ActionsRunner.WinX64 {
			changes = append(changes, runnerChange("actions_runner.win_x64", cur.ActionsRunner.WinX64, runners.WinX64))
			next.ActionsRunner.WinX64 = runners.WinX64
		}
	}

	if zstd, err := u.latestZstd(ctx); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("zstd: %w", err)
	} else if zstd != cur.WindowsTools.Zstd {
		changes = append(changes, toolChange("windows_tools.zstd", cur.WindowsTools.Zstd, zstd))
		next.WindowsTools.Zstd = zstd
	}

	if gitTool, err := u.latestGitForWindows(ctx); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("git-for-windows: %w", err)
	} else if gitTool != cur.WindowsTools.Git {
		changes = append(changes, toolChange("windows_tools.git", cur.WindowsTools.Git, gitTool))
		next.WindowsTools.Git = gitTool
	}

	if pwsh, warn, err := u.latestPowerShell(ctx, cur.WindowsTools.PowerShell); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("powershell: %w", err)
	} else {
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if pwsh != cur.WindowsTools.PowerShell {
			changes = append(changes, toolChange("windows_tools.powershell", cur.WindowsTools.PowerShell, pwsh))
			next.WindowsTools.PowerShell = pwsh
		}
	}

	if err := next.Validate(); err != nil {
		return pins.Manifest{}, nil, nil, fmt.Errorf("updated pins failed validation: %w", err)
	}
	return next, changes, warnings, nil
}

type githubRelease struct {
	Tag        string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
}

func (u updater) fetchGitHubRelease(ctx context.Context, ownerRepo string) (githubRelease, error) {
	body, err := u.get(ctx, strings.TrimRight(u.githubAPI, "/")+"/repos/"+ownerRepo+"/releases/latest", true, maxGitHubResponseBytes)
	if err != nil {
		return githubRelease{}, err
	}
	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return githubRelease{}, fmt.Errorf("decode %s release: %w", ownerRepo, err)
	}
	if rel.Draft || rel.Prerelease || rel.Tag == "" {
		return githubRelease{}, fmt.Errorf("%s latest release %q is not stable", ownerRepo, rel.Tag)
	}
	return rel, nil
}

func (u updater) fetchGitHubReleases(ctx context.Context, ownerRepo string) ([]githubRelease, error) {
	body, err := u.get(ctx, strings.TrimRight(u.githubAPI, "/")+"/repos/"+ownerRepo+"/releases?per_page=20", true, maxGitHubResponseBytes)
	if err != nil {
		return nil, err
	}
	var rels []githubRelease
	if err := json.Unmarshal(body, &rels); err != nil {
		return nil, fmt.Errorf("decode %s releases: %w", ownerRepo, err)
	}
	return rels, nil
}

func findGitHubAsset(rel githubRelease, name, expectedURL string) (sha256Hex string, size int64, err error) {
	var found bool
	for _, a := range rel.Assets {
		if a.Name != name {
			continue
		}
		if found {
			return "", 0, fmt.Errorf("duplicate asset %q", name)
		}
		digest, ok := strings.CutPrefix(a.Digest, "sha256:")
		if !ok || a.State != "uploaded" || a.Size <= 0 {
			return "", 0, fmt.Errorf("asset %q lacks verified sha256 digest or uploaded state", name)
		}
		if expectedURL != "" && a.URL != expectedURL {
			return "", 0, fmt.Errorf("asset %q URL %q does not match expected %q", name, a.URL, expectedURL)
		}
		sha256Hex, size, found = digest, a.Size, true
	}
	if !found {
		return "", 0, fmt.Errorf("asset %q not found in release %s", name, rel.Tag)
	}
	return sha256Hex, size, nil
}

func (u updater) latestActionsRunners(ctx context.Context) (pins.ActionsRunner, error) {
	rel, err := u.fetchGitHubRelease(ctx, "actions/runner")
	if err != nil {
		return pins.ActionsRunner{}, err
	}
	ver, ok := strings.CutPrefix(rel.Tag, "v")
	if !ok || ver == "" {
		return pins.ActionsRunner{}, fmt.Errorf("unexpected actions/runner tag %q", rel.Tag)
	}
	resolve := func(target string) (pins.RunnerPin, error) {
		p := pins.RunnerPin{Version: ver}
		digest, size, err := findGitHubAsset(rel, p.Filename(target), p.URL(target))
		if err != nil {
			return pins.RunnerPin{}, err
		}
		p.SHA256, p.Size = digest, size
		return p, nil
	}
	arm64, err := resolve("linux-arm64")
	if err != nil {
		return pins.ActionsRunner{}, err
	}
	x64, err := resolve("linux-x64")
	if err != nil {
		return pins.ActionsRunner{}, err
	}
	win, err := resolve("win-x64")
	if err != nil {
		return pins.ActionsRunner{}, err
	}
	return pins.ActionsRunner{LinuxARM64: arm64, LinuxX64: x64, WinX64: win}, nil
}

func (u updater) latestZstd(ctx context.Context) (pins.ToolPin, error) {
	rel, err := u.fetchGitHubRelease(ctx, "meta/zstd")
	if err != nil {
		return pins.ToolPin{}, err
	}
	ver, ok := strings.CutPrefix(rel.Tag, "v")
	if !ok || ver == "" {
		return pins.ToolPin{}, fmt.Errorf("unexpected zstd tag %q", rel.Tag)
	}
	name := "zstd-v" + ver + "-win64.zip"
	expected := "https://github.com/meta/zstd/releases/download/" + rel.Tag + "/" + name
	digest, _, err := findGitHubAsset(rel, name, expected)
	if err != nil {
		return pins.ToolPin{}, err
	}
	return pins.ToolPin{Version: ver, URL: expected, SHA256: digest}, nil
}

func (u updater) latestGitForWindows(ctx context.Context) (pins.ToolPin, error) {
	rel, err := u.fetchGitHubRelease(ctx, "git-for-windows/git")
	if err != nil {
		return pins.ToolPin{}, err
	}
	ver, ok := strings.CutPrefix(rel.Tag, "v")
	if !ok {
		return pins.ToolPin{}, fmt.Errorf("unexpected git tag %q", rel.Tag)
	}
	base, suffix, ok := strings.Cut(ver, ".windows.")
	if !ok || base == "" || suffix == "" {
		return pins.ToolPin{}, fmt.Errorf("unexpected git version %q", ver)
	}
	installerVer := base
	if suffix != "1" {
		installerVer = base + "." + suffix
	}
	name := "Git-" + installerVer + "-64-bit.exe"
	expected := "https://github.com/git-for-windows/git/releases/download/" + rel.Tag + "/" + name
	digest, _, err := findGitHubAsset(rel, name, expected)
	if err != nil {
		return pins.ToolPin{}, err
	}
	return pins.ToolPin{Version: ver, URL: expected, SHA256: digest}, nil
}

// latestPowerShell scans recent stable releases and selects the highest
// numeric PowerShell 7.x release publishing a verified win-x64 MSI installer.
// It never downgrades below current; if only older or non-MSI releases exist,
// current is retained with a warning.
func (u updater) latestPowerShell(ctx context.Context, current pins.ToolPin) (pins.ToolPin, string, error) {
	rels, err := u.fetchGitHubReleases(ctx, "PowerShell/PowerShell")
	if err != nil {
		return pins.ToolPin{}, "", err
	}
	curVer, curOK := parseSemver3(current.Version)
	var (
		best    pins.ToolPin
		bestVer [3]int
		bestOK  bool
		skipped []string
	)
	for _, rel := range rels {
		if rel.Draft || rel.Prerelease || rel.Tag == "" {
			continue
		}
		ver, ok := strings.CutPrefix(rel.Tag, "v")
		if !ok || ver == "" {
			continue
		}
		parsed, ok := parseSemver3(ver)
		if !ok || parsed[0] != 7 {
			skipped = append(skipped, rel.Tag)
			continue
		}
		name := "PowerShell-" + ver + "-win-x64.msi"
		expected := "https://github.com/PowerShell/PowerShell/releases/download/" + rel.Tag + "/" + name
		digest, _, err := findGitHubAsset(rel, name, expected)
		if err != nil {
			skipped = append(skipped, rel.Tag)
			continue
		}
		if !bestOK || compareSemver3(parsed, bestVer) > 0 {
			best = pins.ToolPin{Version: ver, URL: expected, SHA256: digest}
			bestVer = parsed
			bestOK = true
		}
	}
	if !bestOK {
		return current, fmt.Sprintf("PowerShell retained %s (no recent stable 7.x release published a verified win-x64.msi)", current.Version), nil
	}
	if curOK && compareSemver3(bestVer, curVer) < 0 {
		return current, fmt.Sprintf("PowerShell retained %s (highest MSI candidate v%s is older)", current.Version, best.Version), nil
	}
	var warn string
	if len(skipped) > 0 {
		warn = fmt.Sprintf("PowerShell skipped %s (incompatible or no verified win-x64.msi); selected v%s", strings.Join(skipped, ", "), best.Version)
	}
	return best, warn, nil
}

func runnerChange(name string, cur, next pins.RunnerPin) change {
	if cur.Version != next.Version {
		return change{name, cur.Version, next.Version}
	}
	var parts []string
	if cur.Size != next.Size {
		parts = append(parts, fmt.Sprintf("size %d -> %d", cur.Size, next.Size))
	}
	if cur.SHA256 != next.SHA256 {
		parts = append(parts, fmt.Sprintf("sha256 %s -> %s", shortHash(cur.SHA256), shortHash(next.SHA256)))
	}
	return change{name, cur.Version, fmt.Sprintf("%s (%s)", next.Version, strings.Join(parts, ", "))}
}

func toolChange(name string, cur, next pins.ToolPin) change {
	if cur.Version != next.Version {
		return change{name, cur.Version, next.Version}
	}
	var parts []string
	if cur.URL != next.URL {
		parts = append(parts, "url updated")
	}
	if cur.SHA256 != next.SHA256 {
		parts = append(parts, fmt.Sprintf("sha256 %s -> %s", shortHash(cur.SHA256), shortHash(next.SHA256)))
	}
	return change{name, cur.Version, fmt.Sprintf("%s (%s)", next.Version, strings.Join(parts, ", "))}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func parseSemver3(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') || strings.Trim(p, "0123456789") != "" {
			return out, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareSemver3(a, b [3]int) int {
	for i := range 3 {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

type simpleStreams struct {
	Products map[string]struct {
		Versions map[string]struct {
			Items map[string]struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"items"`
		} `json:"versions"`
	} `json:"products"`
}

func (u updater) latestUbuntuNoble(ctx context.Context) (pins.UbuntuARM64, pins.UbuntuAMD64, error) {
	base := strings.TrimRight(u.ubuntuBase, "/")
	limit := u.streamsLimit
	if limit <= 0 {
		limit = maxUbuntuStreamsBytes
	}
	body, err := u.get(ctx, base+"/releases/streams/v1/com.ubuntu.cloud:released:download.json", false, limit)
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, err
	}
	var streams simpleStreams
	if err := json.Unmarshal(body, &streams); err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("decode Ubuntu SimpleStreams: %w", err)
	}

	armRel, armItem, err := latestStreamDisk(streams, "com.ubuntu.cloud:server:24.04:arm64")
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("arm64: %w", err)
	}
	const armImg = "ubuntu-24.04-server-cloudimg-arm64.img"
	armSums, err := u.fetchSHA256SUMS(ctx, base+"/releases/noble/"+armRel+"/SHA256SUMS")
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("arm64 SHA256SUMS: %w", err)
	}
	if sum := armSums[armImg]; sum == "" || sum != armItem.sha256 {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("arm64 SHA256SUMS mismatch for %s", armRel)
	}
	arm := pins.UbuntuARM64{
		Release: armRel,
		Image:   armImg,
		SHA256:  armItem.sha256,
		Size:    armItem.size,
	}

	amdRel, amdItem, err := latestStreamDisk(streams, "com.ubuntu.cloud:server:24.04:amd64")
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("amd64: %w", err)
	}
	amdSums, err := u.fetchSHA256SUMS(ctx, base+"/releases/noble/"+amdRel+"/SHA256SUMS")
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("amd64 SHA256SUMS: %w", err)
	}
	const amdBase = "ubuntu-24.04-server-cloudimg-amd64"
	if sum := amdSums[amdBase+".img"]; sum == "" || sum != amdItem.sha256 {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("amd64 SHA256SUMS mismatch for %s", amdRel)
	}
	unpackedSums, err := u.fetchSHA256SUMS(ctx, base+"/releases/noble/"+amdRel+"/unpacked/SHA256SUMS")
	if err != nil {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("amd64 unpacked SHA256SUMS: %w", err)
	}
	kernelSum := unpackedSums[amdBase+"-vmlinuz-generic"]
	initrdSum := unpackedSums[amdBase+"-initrd-generic"]
	if kernelSum == "" || initrdSum == "" {
		return pins.UbuntuARM64{}, pins.UbuntuAMD64{}, fmt.Errorf("missing kernel or initrd digest in %s/unpacked/SHA256SUMS", amdRel)
	}
	amd := pins.UbuntuAMD64{
		Release:      amdRel,
		DiskSHA256:   amdItem.sha256,
		KernelSHA256: kernelSum,
		InitrdSHA256: initrdSum,
	}
	return arm, amd, nil
}

type streamDisk struct {
	sha256 string
	size   int64
}

func latestStreamDisk(s simpleStreams, product string) (string, streamDisk, error) {
	p, ok := s.Products[product]
	if !ok || len(p.Versions) == 0 {
		return "", streamDisk{}, fmt.Errorf("product %q missing", product)
	}
	var dates []string
	for k := range p.Versions {
		if len(k) == 8 && strings.Trim(k, "0123456789") == "" {
			dates = append(dates, k)
		}
	}
	if len(dates) == 0 {
		return "", streamDisk{}, fmt.Errorf("no dated versions for %q", product)
	}
	sort.Strings(dates)
	latest := dates[len(dates)-1]
	disk, ok := p.Versions[latest].Items["disk1.img"]
	if !ok || disk.SHA256 == "" || disk.Size <= 0 {
		return "", streamDisk{}, fmt.Errorf("disk1.img missing for %s %s", product, latest)
	}
	return "release-" + latest, streamDisk{sha256: strings.ToLower(disk.SHA256), size: disk.Size}, nil
}

func (u updater) fetchSHA256SUMS(ctx context.Context, rawURL string) (map[string]string, error) {
	body, err := u.get(ctx, rawURL, false, maxChecksumsBytes)
	if err != nil {
		return nil, err
	}
	return parseSHA256SUMS(bytes.NewReader(body)), nil
}

func parseSHA256SUMS(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		out[name] = digest
	}
	return out
}

func (u updater) get(ctx context.Context, endpoint string, isGitHubAPI bool, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "bivouac-bump-pins")
	if isGitHubAPI {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
		if u.githubToken != "" {
			req.Header.Set("Authorization", "Bearer "+u.githubToken)
		}
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", endpoint, limit)
	}
	return body, nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pins-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
