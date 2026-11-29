//go:build !windows

package tun

import (
	"errors"
	"time"
)

func waitForPIDExit(_ int, _ time.Duration) {}

func elevateSelf(_ string) error {
	return errors.New("UAC elevation is only supported on Windows")
}
