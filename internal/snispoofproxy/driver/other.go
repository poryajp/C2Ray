//go:build !windows && !linux

package driver

import (
	"context"
	"errors"
	"runtime"
)

func resolveDriverDirPlatform(_ string) (string, bool) {
	return "", false
}

func detectPlatform(_ string) Capabilities {
	return Capabilities{
		Supported: false,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Backend:   "unsupported",
		Reason:    "SNI-spoof proxy is only supported on Windows and Linux",
	}
}

func installPlatform(_ context.Context, _ InstallOptions) (string, error) {
	return "", errors.New("SNI-spoof proxy is not supported on this operating system")
}
