package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// FetchLinux caches a trusted, pinned ZIP. The source and signed redirect
// targets stay out of diagnostics and filenames.
func FetchLinux(ctx context.Context, source, pin, parent string) (string, error) {
	return fetchLinux(ctx, source, pin, parent, nil)
}

func linuxHTTPS(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func fetchLinux(ctx context.Context, source, pin, parent string, transport http.RoundTripper) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil || !linuxHTTPS(req.URL) || strings.ContainsAny(source, "?#") {
		return "", errors.New("use an HTTPS Linux ZIP URL without credentials, query or fragment")
	}
	if len(pin) != 2*sha256.Size || strings.Trim(pin, "0123456789abcdefABCDEF") != "" {
		return "", errors.New("provide the trusted Linux ZIP SHA-256 as 64 hex digits")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := checkLinuxParent(parent); err != nil {
		return "", err
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", errors.New("cannot create Linux ZIP directory")
	}
	pin = strings.ToLower(pin)
	dest := filepath.Join(parent, "linux-"+pin+".zip")
	if f, err := openLinuxZip(dest); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return "", errors.New("cannot open cached Linux ZIP")
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil || reparse(info) || !info.Mode().IsRegular() || info.Size() > maxLinuxZip {
			return "", errors.New("invalid Linux ZIP cache entry")
		}
		if err = verifyLinuxStream(ctx, io.Discard, f, info.Size(), pin); err != nil {
			return "", err
		}
		return dest, nil
	}
	client := &http.Client{
		Timeout:   24 * time.Hour,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 5 || !linuxHTTPS(next.URL) {
				return errors.New("refused Linux ZIP redirect")
			}
			next.Header.Del("Referer")
			return nil
		},
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("cannot download Linux ZIP. Check the HTTPS source and connectivity")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.ContentLength == 0 || resp.ContentLength > maxLinuxZip {
		return "", errors.New("expected a nonempty Linux ZIP up to 266 GiB and HTTP 200")
	}
	if resp.ContentLength > 0 {
		dir, err := windows.UTF16PtrFromString(parent)
		var free uint64
		if err != nil || windows.GetDiskFreeSpaceEx(dir, &free, nil, nil) != nil {
			return "", errors.New("cannot check free space for the Linux ZIP")
		}
		if uint64(resp.ContentLength) > free {
			return "", errors.New("insufficient free space for the Linux ZIP download")
		}
	}
	tmp, err := os.CreateTemp(parent, ".linux-download-*")
	if err != nil {
		return "", errors.New("cannot stage Linux ZIP download")
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = verifyLinuxStream(ctx, tmp, resp.Body, resp.ContentLength, pin)
	if err == nil {
		err = tmp.Sync()
	}
	if err := errors.Join(err, tmp.Close(), ctx.Err()); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), dest); err != nil {
		return "", errors.New("cannot publish verified Linux ZIP without replacing an existing file")
	}
	return dest, nil
}

func verifyLinuxStream(ctx context.Context, dst io.Writer, src io.Reader, size int64, pin string) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(zipInput{ctx, src}, maxLinuxZip+1))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errors.New("incomplete Linux ZIP. Check connectivity and free disk space")
	}
	if n == 0 || n > maxLinuxZip || (size >= 0 && n != size) || hex.EncodeToString(h.Sum(nil)) != pin {
		return errors.New("failed Linux ZIP size or SHA-256 verification")
	}
	return nil
}
