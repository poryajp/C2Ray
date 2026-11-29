//go:build !windows

package tun

import (
	"context"
	"errors"
)

func installWintun(_ context.Context, _ WintunInstallOptions) (string, error) {
	return "", errors.New("wintun.dll installation is only applicable on Windows")
}
