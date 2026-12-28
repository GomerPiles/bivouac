package runner

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func releaseResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
}

func TestShareMetadataAndRespectThrottle(t *testing.T) {
	n := 0
	s := Source{transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		n++
		resp := releaseResponse("")
		resp.StatusCode = http.StatusTooManyRequests
		resp.Header = http.Header{"Retry-After": {"120"}}
		return resp, nil
	})}.Cycle()
	start := time.Now()
	for _, target := range []Target{"win-x64", "linux-x64"} {
		_, err := s.Resolve(t.Context(), target, "")
		if RetryAfter(err).Before(start.Add(2 * time.Minute)) {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatal("duplicate latest release request")
	}
}

func TestSourceResolveAndDownload(t *testing.T) {
	const data = "package"
	const version = "2.339.1"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	for _, target := range []Target{"win-x64", "linux-x64", "linux-arm64", "osx-arm64"} {
		t.Run(string(target), func(t *testing.T) {
			ext := ".tar.gz"
			if target == "win-x64" {
				ext = ".zip"
			}
			name := "actions-runner-" + string(target) + "-2.339.1" + ext
			url := "https://github.com/actions/runner/releases/download/v2.339.1/" + name
			const assetHost = "https://release-assets.githubusercontent.com/fixture"
			s := Source{transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != "GET" || req.Header.Get("Authorization") != "" || req.Header.Get("Referer") != "" {
					t.Fatal("unexpected release request")
				}
				switch req.URL.String() {
				case "https://api.github.com/repos/actions/runner/releases/latest", "https://api.github.com/repos/actions/runner/releases/tags/v2.339.1":
					return releaseResponse(fmt.Sprintf(`{"tag_name":"v2.339.1","draft":false,"prerelease":false,"assets":[{},{"name":%q,"browser_download_url":%q,"size":7,"state":"uploaded","digest":"sha256:%s"}]}`, name, url, hash)), nil
				case url:
					resp := releaseResponse("")
					resp.StatusCode = http.StatusFound
					resp.Header = http.Header{"Location": {assetHost}}
					return resp, nil
				case assetHost:
					return releaseResponse(data), nil
				}
				t.Fatal("unexpected release endpoint")
				return nil, errors.New("unexpected request")
			})}
			for _, pin := range []string{"", version} {
				a, err := s.Resolve(t.Context(), target, pin)
				if err != nil || a != (Archive{Size: 7, Version: version, SHA256: hash}) {
					t.Fatalf("invalid release metadata %+v %v", a, err)
				}
				var b strings.Builder
				if err := s.Download(t.Context(), target, a, &b); err != nil || b.String() != data {
					t.Fatalf("download: %v", err)
				}
			}
		})
	}
}

func TestSourceRejectsUnverifiedMetadata(t *testing.T) {
	const asset = `{"name":"actions-runner-win-x64-2.339.1.zip","state":"uploaded","size":7,"browser_download_url":"https://github.com/actions/runner/releases/download/v2.339.1/actions-runner-win-x64-2.339.1.zip","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	const release = `{"tag_name":"v2.339.1","draft":false,"prerelease":false,"assets":[` + asset + `]}`
	for _, change := range [][2]string{
		{"sha256:", "md5:"}, {"sha256:a", "sha256:g"}, {"false", "true"},
		{`"prerelease":false`, `"prerelease":true`}, {"uploaded", "missing"}, {"github.com", "example.org"},
		{"win-x64", "linux-x64"}, {"2.339.1", "2.339.2"}, {`"size":7`, `"size":0`}, {`"size":7`, `"size":1000000000`},
		{asset, asset + "," + asset}, {release, release + "x"},
	} {
		s := Source{transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return releaseResponse(strings.Replace(release, change[0], change[1], 1)), nil
		})}
		if _, err := s.Resolve(t.Context(), "win-x64", "2.339.1"); err == nil {
			t.Errorf("accepted mutated release field %s", change[0])
		}
	}
}

func TestSourceRejectsBadDownloads(t *testing.T) {
	a := Archive{Version: "2.339.1", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("package"))), Size: 7}
	for _, data := range []string{"pack", "package-extra", "another", "redirect", "transport"} {
		s := Source{transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host != "github.com" {
				t.Fatal("followed untrusted redirect")
			}
			resp := releaseResponse(data)
			switch data {
			case "redirect":
				resp.StatusCode = http.StatusFound
				resp.Header = http.Header{"Location": {"https://example.org/file"}}
			case "transport":
				return nil, errors.New("private error")
			}
			return resp, nil
		})}
		if err := s.Download(t.Context(), "linux-x64", a, io.Discard); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid download error %v", err)
		}
	}
}

type retirementStub struct{}

func (retirementStub) RunnerSchedule(context.Context, string) (time.Time, time.Time, error) {
	return time.Unix(77, 0), time.Time{}, nil
}

func TestSourceInputsAndSchedule(t *testing.T) {
	s := Source{Retirement: retirementStub{}, transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected network access")
		return nil, errors.New("unexpected request")
	})}
	if _, err := s.Resolve(t.Context(), "../", ""); err == nil {
		t.Fatal("invalid target accepted")
	}
	for _, v := range []string{"v2.1.0", "2.01.0", "1.2.3-pre", "2..3", "1.2.3/..", "12345.1.2", "2.1"} {
		if _, err := s.Resolve(t.Context(), "win-x64", v); err == nil {
			t.Fatal("invalid pin accepted", v)
		}
		if _, _, err := s.Schedule(t.Context(), v); err == nil {
			t.Fatal("invalid version accepted", v)
		}
	}
	if d, run, err := s.Schedule(t.Context(), "2.1.0"); err != nil || d.Unix() != 77 || !run.IsZero() {
		t.Fatal("valid schedule lost", err)
	}
	if _, _, err := (Source{}).Schedule(t.Context(), "2.1.0"); err == nil {
		t.Fatal("missing credentials interpreted as no deprecation")
	}
}
