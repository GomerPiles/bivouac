package linuxguest

import (
	"encoding/json"
	"errors"
	"path"
	"strings"
)

const (
	CloudUser         = "bivouac"
	CloudMarker       = "bivouac-crosvm-noble-v1"
	cloudRunnerURL    = "https://github.com/actions/runner/releases/download/v2.339.1/actions-runner-linux-x64-2.339.1.tar.gz"
	cloudRunnerSHA256 = "54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f"
)

// A fixed vocabulary keeps package output, URLs and guest paths off the host.
func CloudResult(data []byte) error {
	switch strings.TrimSpace(string(data)) {
	case "ready":
		return nil
	case "boot":
		return errors.New("stock image requires Ubuntu 24.04 amd64, cloud-init, an expanded root partition and the setup seed")
	case "packages":
		return errors.New("the Ubuntu package installation failed. Check public DNS, archive access and disk space")
	case "graphics":
		return errors.New("the Ubuntu guest could not initialize gfxstream Vulkan. Check the host GPU driver and matching Crosvm build")
	case "runner":
		return errors.New("the pinned Linux runner download, digest or installation failed. Check guest access to GitHub releases")
	case "services":
		return errors.New("the Ubuntu guest could not configure Docker, SSH or cloud-init for reuse")
	default:
		return errors.New("missing or invalid Ubuntu preparation result")
	}
}

const cloudDriver = "/usr/lib/x86_64-linux-gnu/libvulkan_gfxstream.so"
const containerICD = "/opt/bivouac-gpu/gfxstream.json"

// Mount the selected Vulkan ICD and its distro libraries privately. Leave the
// container's own dynamic loader and libc in charge of process startup.
func cloudCDI(icd string, deps []byte) ([]byte, error) {
	if path.Dir(icd) != "/usr/share/vulkan/icd.d" || !strings.HasPrefix(path.Base(icd), "gfxstream") || path.Ext(icd) != ".json" {
		return nil, errors.New("missing gfxstream ICD")
	}
	type mount struct {
		Host    string   `json:"hostPath"`
		Target  string   `json:"containerPath"`
		Options []string `json:"options"`
	}
	ro := []string{"ro", "bind"}
	mounts := []mount{{icd, containerICD, ro}, {cloudDriver, cloudDriver, ro}}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(deps), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "=>" {
			continue
		}
		src := fields[2]
		name := path.Base(src)
		if (path.Dir(src) != "/lib/x86_64-linux-gnu" && path.Dir(src) != "/usr/lib/x86_64-linux-gnu") || path.Clean(src) != src || name != fields[0] || !strings.HasPrefix(name, "lib") || !strings.Contains(name, ".so") {
			return nil, errors.New("unknown driver dependency")
		}
		if seen[name] || name == "libc.so.6" || name == "libm.so.6" || name == "libpthread.so.0" || name == "libdl.so.2" || name == "librt.so.1" {
			continue
		}
		seen[name] = true
		mounts = append(mounts, mount{src, "/opt/bivouac-gpu/lib/" + name, ro})
	}
	if len(seen) == 0 {
		return nil, errors.New("missing driver dependencies")
	}
	edits := map[string]any{"env": []string{"VK_DRIVER_FILES=" + containerICD, "VK_ICD_FILENAMES=" + containerICD, "LD_LIBRARY_PATH=/opt/bivouac-gpu/lib:/usr/lib/x86_64-linux-gnu"}, "deviceNodes": []map[string]string{{"path": "/dev/dri/renderD128", "permissions": "rw"}}, "mounts": mounts}
	return json.Marshal(map[string]any{"cdiVersion": "0.5.0", "kind": "ci.local/gpu", "devices": []any{map[string]any{"name": "all", "containerEdits": edits}}})
}
