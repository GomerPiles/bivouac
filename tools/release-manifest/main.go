// Command release-manifest builds and signs release.json for GitHub Releases,
// and generates Ed25519 release signing keys.
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: release-manifest <keygen|build|verify> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Stdout)
	case "build":
		err = buildCmd(os.Args[2:])
	case "verify":
		err = verifyCmd(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func keygen(out io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "PUBLIC_KEY=%s\nPRIVATE_KEY_SEED=%s\n",
		base64.StdEncoding.EncodeToString(pub),
		base64.StdEncoding.EncodeToString(priv.Seed()),
	)
	return err
}

func buildCmd(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	version := fs.String("version", "", "release version (e.g. v0.1.0)")
	repo := fs.String("repo", selfupdate.DefaultRepo, "GitHub repository (owner/name)")
	darwinPath := fs.String("darwin", "", "path to bivouac-darwin-arm64.tar.gz")
	windowsPath := fs.String("windows", "", "path to bivouac-windows-amd64.zip")
	outPath := fs.String("out", "dist/release.json", "output path for release.json")
	signEnv := fs.String("sign-key-env", "", "optional env var holding base64 Ed25519 32-byte private key seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var signSeed string
	if *signEnv != "" {
		signSeed = strings.TrimSpace(os.Getenv(*signEnv))
	}
	return buildManifest(*version, *repo, *darwinPath, *windowsPath, *outPath, signSeed)
}

func buildManifest(version, repo, darwinPath, windowsPath, outPath, signSeed string) error {
	if !selfupdate.ValidVersion(version) {
		return fmt.Errorf("invalid --version %q", version)
	}
	if !selfupdate.ValidRepo(repo) {
		return fmt.Errorf("invalid --repo %q", repo)
	}
	if darwinPath == "" && windowsPath == "" {
		return errors.New("at least one of --darwin or --windows is required")
	}
	tag := selfupdate.Tag(version)
	prefix := "https://github.com/" + repo + "/releases/download/" + tag + "/"
	assets := map[string]selfupdate.Asset{}

	if darwinPath != "" {
		digest, size, err := fileDigestSize(darwinPath)
		if err != nil {
			return err
		}
		sums, err := readTarGzChecksums(darwinPath)
		if err != nil {
			return err
		}
		name := filepath.Base(darwinPath)
		assets["darwin/arm64"] = selfupdate.Asset{
			Name:              name,
			URL:               prefix + name,
			SHA256:            digest,
			Size:              size,
			LinuxHelperSHA256: sums["bivouac-linux-arm64"],
		}
	}
	if windowsPath != "" {
		digest, size, err := fileDigestSize(windowsPath)
		if err != nil {
			return err
		}
		sums, err := readZipChecksums(windowsPath)
		if err != nil {
			return err
		}
		pin, err := selfupdate.WindowsRuntimePin(sums)
		if err != nil {
			return err
		}
		name := filepath.Base(windowsPath)
		assets["windows/amd64"] = selfupdate.Asset{
			RuntimeSHA256:     pin,
			Name:              name,
			URL:               prefix + name,
			SHA256:            digest,
			Size:              size,
			LinuxHelperSHA256: sums["bivouac-linux-amd64"],
			VMHostSHA256:      sums["bivouac-vmhost.exe"],
		}
	}

	recipe := vzrecipe.Registry()[0]
	m := selfupdate.Manifest{
		Schema:      selfupdate.SchemaVersion,
		Version:     tag,
		PublishedAt: time.Now().UTC().Truncate(time.Second),
		Contracts: selfupdate.Contracts{
			Crosvm:              selfupdate.CrosvmContract,
			GuestAgentVersion:   guestagent.Version,
			WindowsContract:     guestagent.WindowsContract,
			VZLinuxRecipe:       recipe.Name,
			VZLinuxSourceSHA256: recipe.Source.SHA256,
			VZLinuxRunnerSHA256: recipe.Runner.SHA256,
		},
		Assets: assets,
	}
	if err := m.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(outPath, raw, 0o600); err != nil {
		return err
	}
	if signSeed != "" {
		seed, err := base64.StdEncoding.DecodeString(signSeed)
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("invalid base64 Ed25519 32-byte private key seed")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		sig, err := selfupdate.Sign(priv, raw)
		if err != nil {
			return err
		}
		if err := os.WriteFile(outPath+".sig", []byte(sig+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func verifyCmd(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "dist/release.json", "path to release.json")
	sigPath := fs.String("sig", "dist/release.json.sig", "path to release.json.sig")
	pubKey := fs.String("public-key", "", "base64 Ed25519 public key embedded in release binaries")
	signEnv := fs.String("sign-key-env", "", "optional env var holding base64 Ed25519 32-byte private key seed to verify keypair match")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var seed string
	if *signEnv != "" {
		seed = strings.TrimSpace(os.Getenv(*signEnv))
	}
	return verifyManifest(*manifestPath, *sigPath, *pubKey, seed)
}

func verifyManifest(manifestPath, sigPath, pubKeyEncoded, signSeed string) error {
	pub, err := selfupdate.ParsePublicKey(pubKeyEncoded)
	if err != nil {
		return err
	}
	if signSeed != "" {
		rawSeed, err := base64.StdEncoding.DecodeString(signSeed)
		if err != nil || len(rawSeed) != ed25519.SeedSize {
			return errors.New("invalid base64 Ed25519 32-byte private key seed")
		}
		derived := ed25519.NewKeyFromSeed(rawSeed).Public().(ed25519.PublicKey)
		if !derived.Equal(pub) {
			return errors.New("release signing key does not match embedded BIVOUAC_RELEASE_PUBLIC_KEY")
		}
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	if err := selfupdate.VerifySignature(pub, raw, string(sig)); err != nil {
		return err
	}
	_, err = selfupdate.DecodeManifest(raw)
	return err
}

func fileDigestSize(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func readTarGzChecksums(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("tar.gz missing SHA256SUMS")
		}
		if err != nil {
			return nil, err
		}
		if h.Name == "SHA256SUMS" {
			return parseChecksums(tr), nil
		}
	}
}

func readZipChecksums(path string) (map[string]string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	for _, zf := range zr.File {
		if zf.Name != "SHA256SUMS" {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		return parseChecksums(rc), nil
	}
	return nil, errors.New("zip missing SHA256SUMS")
}

func parseChecksums(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 {
			out[fields[1]] = strings.ToLower(fields[0])
		}
	}
	return out
}
