//go:build !windows || !amd64

package crosvm

import (
	"context"
	"errors"
	"io"
)

func checkHostVulkan(context.Context) error { return RunVulkanProbe(nil) }

func RunVulkanProbe(io.Writer) error {
	return errors.New("host Vulkan is unavailable (probe requires Windows/amd64)")
}
