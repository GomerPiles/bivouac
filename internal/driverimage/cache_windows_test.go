//go:build windows

package driverimage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func fixture(t *testing.T) (*Cache, string, string, *int) {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	driverDir := filepath.Join(root, "display.inf_package")
	cacheDir := filepath.Join(root, "cache")
	for _, path := range []string{baseDir, driverDir, cacheDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(baseDir, "disk.vhdx")
	data := []byte("immutable prepared base")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	manifest, _ := json.Marshal(map[string]string{"output": source, "sha256": hex.EncodeToString(hash[:])})
	if err := os.WriteFile(filepath.Join(baseDir, "manifest.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(driverDir, "driver.dll"), []byte("driver-one"), 0600); err != nil {
		t.Fatal(err)
	}
	prepared := new(int)
	c := &Cache{root: cacheDir, bases: map[string]base{}, recent: map[string]string{}, discover: func() ([]string, error) { return []string{driverDir}, nil }, check: noCheck, grant: noCheck,
		createDisk: func(child, _ string) error { return os.WriteFile(child, []byte("differencing-parent"), 0600) },
		prepare: func(_ context.Context, _ string, disk string, _ []string, packages []Package) error {
			*prepared++
			return os.WriteFile(disk, []byte(packages[0].Files[0].SHA256), 0600)
		}}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c, source, driverDir, prepared
}

func TestCacheReuseAndAutomaticDriverChange(t *testing.T) {
	c, source, driver, prepared := fixture(t)
	first, reused, err := c.Ensure(t.Context(), source)
	if err != nil || reused || *prepared != 1 {
		t.Fatal(first, reused, err)
	}
	second, reused, err := c.Ensure(t.Context(), source)
	if err != nil || !reused || first != second || *prepared != 1 {
		t.Fatal("cache hit prepared a new image", reused, err)
	}
	if err := os.WriteFile(filepath.Join(driver, "driver.dll"), []byte("driver-two"), 0600); err != nil {
		t.Fatal(err)
	}
	third, reused, err := c.Ensure(t.Context(), source)
	if err != nil || reused || first == third || *prepared != 2 {
		t.Fatal("driver change did not regenerate", reused, err)
	}
	if _, err := os.Stat(first); err != nil {
		t.Fatal("old generation was removed", err)
	}
	if _, _, err := c.Ensure(t.Context(), source); err != nil {
		t.Fatal(err)
	}
}

func TestCacheRefusesCorruptionAndRetainsFailedPreparation(t *testing.T) {
	c, source, _, prepared := fixture(t)
	path, _, err := c.Ensure(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("corrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Ensure(t.Context(), source); err == nil || *prepared != 1 {
		t.Fatal("corrupt generation reused or overwritten")
	}
	c2, source2, _, _ := fixture(t)
	c2.prepare = func(context.Context, string, string, []string, []Package) error {
		return errors.New("injected detach failure")
	}
	if _, _, err := c2.Ensure(t.Context(), source2); err == nil {
		t.Fatal("failed preparation published")
	}
	entries, err := os.ReadDir(c2.root)
	if err != nil || len(entries) != 1 {
		t.Fatal("failed workspace was not retained", err)
	}
	if filepath.Base(entries[0].Name())[:12] != "bivouac-gpu-" {
		t.Fatal("failure became a published key")
	}
}

func TestCacheRefusesHostDriverChangeDuringPreparation(t *testing.T) {
	c, source, driver, _ := fixture(t)
	previous := c.prepare
	c.prepare = func(ctx context.Context, workspace, disk string, paths []string, packages []Package) error {
		if err := previous(ctx, workspace, disk, paths, packages); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(driver, "driver.dll"), []byte("changed-mid-build"), 0600)
	}
	if _, _, err := c.Ensure(t.Context(), source); err == nil {
		t.Fatal("mixed driver generation published")
	}
}

func TestCacheRefusesInsufficientSpaceBeforeCreatingWorkspace(t *testing.T) {
	c, source, _, prepared := fixture(t)
	c.space = func(_ string, required int64) error {
		if required < 5<<30 {
			t.Fatal("missing free-space reserve")
		}
		return errors.New("injected space refusal")
	}
	if _, _, err := c.Ensure(t.Context(), source); err == nil || *prepared != 0 {
		t.Fatal("preparation bypassed the space guard")
	}
	entries, err := os.ReadDir(c.root)
	if err != nil || len(entries) != 0 {
		t.Fatal("space refusal created a workspace", err)
	}
}

func TestNativeDiscovery(t *testing.T) {
	if os.Getenv("BIVOUAC_GPU_INVENTORY_TEST") != "1" {
		t.Skip("opt-in read-only host inventory")
	}
	paths, err := Discover()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 || len(paths) > 8 {
		t.Fatal("invalid GPU package count")
	}
	t.Logf("discovered %d active GPU packages", len(paths))
}

func TestNativeCache(t *testing.T) {
	source, root := os.Getenv("BIVOUAC_GPU_IMAGE_TEST_BASE"), os.Getenv("BIVOUAC_GPU_IMAGE_TEST_ROOT")
	if source == "" || root == "" {
		t.Skip("opt-in administrator-protected image-cache lab")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	c, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}()
	first, reused, err := c.Ensure(ctx, source)
	if err != nil || reused {
		t.Fatal("cold generation failed", err)
	}
	second, reused, err := c.Ensure(ctx, source)
	if err != nil || !reused || first != second {
		t.Fatal("warm generation failed", err)
	}
	t.Log("native offline preparation and verified cache reuse passed")
}

func TestPreparationScriptParsesInStockPowerShell(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prepare.ps1")
	if err := os.WriteFile(path, []byte(prepareScript), 0600); err != nil {
		t.Fatal(err)
	}
	parser := filepath.Join(t.TempDir(), "parse.ps1")
	const script = `param([string]$Path);$tokens=$null;$errors=$null;$null=[System.Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors);if($errors.Count){exit 1}`
	if err := os.WriteFile(parser, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// #nosec G702 -- Fixed system parser reads only test-owned source, without executing it.
	cmd := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", parser, path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		t.Fatal("stock parser rejected GPU preparation script", err)
	}
}

func TestCachePruneRetainsRecentInUseAndFailedWorkspaces(t *testing.T) {
	c, source, driver, _ := fixture(t)
	var gens []string
	for _, ver := range []string{"driver-1", "driver-2", "driver-3", "driver-4"} {
		if err := os.WriteFile(filepath.Join(driver, "driver.dll"), []byte(ver), 0600); err != nil {
			t.Fatal(err)
		}
		path, _, err := c.Ensure(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		gens = append(gens, path)
		time.Sleep(15 * time.Millisecond)
	}

	// Simulate one valid failed workspace (exact 32-hex suffix + matching owner.json)
	// that Prune must never remove automatically, plus an ambiguous directory that
	// PruneFailed must also preserve.
	validFailedName := "bivouac-gpu-0123456789abcdef0123456789abcdef"
	failedDir := filepath.Join(c.root, validFailedName)
	if err := os.Mkdir(failedDir, 0700); err != nil {
		t.Fatal(err)
	}
	markerBytes, _ := json.Marshal(workspaceMarker{Workspace: failedDir, Key: filepath.Base(filepath.Dir(gens[0]))})
	if err := os.WriteFile(filepath.Join(failedDir, "owner.json"), markerBytes, 0600); err != nil {
		t.Fatal(err)
	}
	// Ambiguous failed dir with short suffix and invalid marker must never be deleted.
	badFailedDir := filepath.Join(c.root, "bivouac-gpu-deadbeef")
	if err := os.Mkdir(badFailedDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badFailedDir, "owner.json"), []byte(`{"workspace":"wrong","key":"bad"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Forged 64-hex published directory with mismatched receipt key must be preserved.
	forgedKey := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	forgedDir := filepath.Join(c.root, forgedKey)
	if err := os.Mkdir(forgedDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(forgedDir, "receipt.json"), []byte(`{"key":"`+forgedKey+`","base":"C:\\base.vhdx"}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Mark gens[0] as referenced by a running guest; keep=2 keeps gens[2], gens[3].
	// Only gens[1] should be pruned.
	res, err := c.Prune(map[string]bool{gens[0]: true}, 2)
	if err != nil {
		t.Fatalf("prune failed: %v", err)
	}
	if len(res.Removed) != 1 || res.Kept != 3 || res.SkippedInUse != 1 || res.FailedWorkspaces != 2 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	if _, err := os.Stat(gens[0]); err != nil {
		t.Fatal("in-use generation was removed")
	}
	if _, err := os.Stat(gens[1]); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unused old generation was not removed")
	}
	if _, err := os.Stat(failedDir); err != nil {
		t.Fatal("failed workspace was auto-deleted by Prune")
	}
	if _, err := os.Stat(forgedDir); err != nil {
		t.Fatal("unverified published-shaped directory was removed")
	}

	st, err := c.Status()
	if err != nil || len(st.Published) != 3 || len(st.Failed) != 2 || len(st.Unknown) != 1 || st.Unknown[0] != forgedKey {
		t.Fatalf("unexpected status: %+v err=%v", st, err)
	}

	// Explicit PruneFailed removes only the verified detached failed workspace
	// and preserves the ambiguous directory.
	failedRes, err := c.PruneFailed(nil)
	if err != nil || len(failedRes.Removed) != 1 || failedRes.Removed[0] != validFailedName {
		t.Fatalf("PruneFailed: res=%+v err=%v", failedRes, err)
	}
	if _, err := os.Stat(failedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("PruneFailed did not remove verified failed workspace")
	}
	if _, err := os.Stat(badFailedDir); err != nil {
		t.Fatal("PruneFailed deleted ambiguous directory with invalid ownership evidence")
	}
}

func TestCachePruneSkipsLockedDisk(t *testing.T) {
	c, source, driver, _ := fixture(t)
	var gens []string
	for _, ver := range []string{"driver-a", "driver-b", "driver-c"} {
		if err := os.WriteFile(filepath.Join(driver, "driver.dll"), []byte(ver), 0600); err != nil {
			t.Fatal(err)
		}
		path, _, err := c.Ensure(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		gens = append(gens, path)
		time.Sleep(15 * time.Millisecond)
	}
	held, err := os.Open(gens[0])
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Prune(nil, 2)
	if closeErr := held.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Removed) != 0 || res.SkippedInUse != 1 {
		t.Fatalf("locked generation should have been skipped: %+v", res)
	}
	dir := filepath.Dir(gens[0])
	extra := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(extra, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Prune(nil, 2); err == nil {
		t.Fatal("unexpected file accepted")
	}
	for _, path := range []string{extra, gens[0], filepath.Join(dir, "receipt.json")} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	// A sharing violation during metadata cleanup must leave a retryable receipt.
	held, err = os.Open(filepath.Join(dir, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err = c.Prune(nil, 2)
	if closeErr := held.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || res.SkippedInUse != 1 {
		t.Fatal("locked receipt", res, err)
	}
	if _, err := os.Stat(gens[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("disk should be removed before receipt", err)
	}
	res, err = c.Prune(nil, 2)
	if err != nil || len(res.Removed) != 1 || res.Removed[0] != filepath.Base(dir) {
		t.Fatal("retry failed", res, err)
	}
}

func TestPruneFailedRetainsLockedDiskAndUnknownPayload(t *testing.T) {
	c, source, _, _ := fixture(t)
	var dir string
	c.prepare = func(_ context.Context, workspace, _ string, _ []string, packages []Package) error {
		dir = workspace
		target := filepath.Join(dir, "payload", payloadNames(packages)[0])
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
		return errors.New("interrupted")
	}
	if _, _, err := c.Ensure(t.Context(), source); err == nil || dir == "" {
		t.Fatal("expected retained preparation")
	}
	disk := filepath.Join(dir, "disk.vhdx")
	held, err := os.Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.PruneFailed(nil)
	if closeErr := held.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || res.SkippedInUse != 1 {
		t.Fatal("locked workspace", res, err)
	}
	extra := filepath.Join(dir, "payload", "unrelated")
	if err := os.WriteFile(extra, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PruneFailed(nil); err == nil {
		t.Fatal("unexpected staged file accepted")
	}
	if _, err := os.Stat(disk); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	res, err = c.PruneFailed(nil)
	if err != nil || len(res.Removed) != 1 || res.Removed[0] != filepath.Base(dir) {
		t.Fatal("retry failed", res, err)
	}
}

func TestCachePruneRemovesPriorScriptGenerationAndReportsUnknown(t *testing.T) {
	c, source, driver, prepared := fixture(t)

	// Synthesize an older published generation created with a previous prepare.ps1 hash.
	baseData, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	baseSum := sha256.Sum256(baseData)
	baseHash := hex.EncodeToString(baseSum[:])
	pkgs, err := inventory(t.Context(), []string{driver}, noCheck)
	if err != nil {
		t.Fatal(err)
	}
	oldScript := sha256.Sum256([]byte("older-prepare-script"))
	oldKey := imageKeyWithScript(oldScript, baseHash+"|"+strings.ToLower(source), pkgs)
	oldDir := filepath.Join(c.root, oldKey)
	if err := os.Mkdir(oldDir, 0700); err != nil {
		t.Fatal(err)
	}
	diskData := []byte("older-script-vhdx")
	diskSum := sha256.Sum256(diskData)
	if err := os.WriteFile(filepath.Join(oldDir, "disk.vhdx"), diskData, 0600); err != nil {
		t.Fatal(err)
	}
	oldReceipt := receipt{
		Key:          oldKey,
		ScriptSHA256: hex.EncodeToString(oldScript[:]),
		Base:         source,
		BaseSHA256:   baseHash,
		Packages:     pkgs,
		Size:         int64(len(diskData)),
		SHA256:       hex.EncodeToString(diskSum[:]),
		CreatedAt:    time.Now().UTC().Add(-time.Hour),
	}
	if err := writeJSON(filepath.Join(oldDir, "receipt.json"), oldReceipt); err != nil {
		t.Fatal(err)
	}

	// Add unrecognized entries plus the daemon.lock file that Status must ignore.
	if err := os.WriteFile(filepath.Join(c.root, "daemon.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.root, "stray-note.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(c.root, "stray-dir"), 0700); err != nil {
		t.Fatal(err)
	}

	// Ensure must not reuse the prior-script generation; it prepares a current one.
	currentPath, reused, err := c.Ensure(t.Context(), source)
	if err != nil || reused || *prepared != 1 || filepath.Dir(currentPath) == oldDir {
		t.Fatalf("expected fresh current generation, got path=%s reused=%v prepared=%d err=%v", currentPath, reused, *prepared, err)
	}

	// Status reports both published generations and the unknown entries (excluding daemon.lock).
	st, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Published) != 2 {
		t.Fatalf("expected 2 published generations, got %+v", st.Published)
	}
	if len(st.Unknown) != 2 || st.Unknown[0] != "stray-dir" || st.Unknown[1] != "stray-note.txt" {
		t.Fatalf("unexpected unknown entries: %+v", st.Unknown)
	}

	// Prune with keep=1 removes the older-script generation while preserving unknown entries.
	res, err := c.Prune(nil, 1)
	if err != nil {
		t.Fatalf("prune failed: %v", err)
	}
	if len(res.Removed) != 1 || res.Removed[0] != oldKey || res.Kept != 1 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	if _, err := os.Stat(oldDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("prior-script generation was not pruned")
	}
	for _, keepPath := range []string{"daemon.lock", "stray-note.txt", "stray-dir"} {
		if _, err := os.Stat(filepath.Join(c.root, keepPath)); err != nil {
			t.Fatalf("unknown/lock entry %s was removed: %v", keepPath, err)
		}
	}
}
