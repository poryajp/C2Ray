//go:build !linux && !windows && !darwin

package tun

import (
	"context"
	"errors"
	"runtime"

	"c2ray/internal/model"
)

func (m *Manager) detectCapabilities() Capabilities {
	return Capabilities{
		Supported: false,
		OS:        runtime.GOOS,
		Reason:    "TUN mode is only supported on Linux, Windows, and macOS",
	}
}

func (m *Manager) preparePlatform(_ context.Context, cfg model.TUNSettings) (PreparedInfo, error) {
	return PreparedInfo{InterfaceName: NormalizeInterfaceName(runtime.GOOS, cfg.InterfaceName)}, nil
}

func (m *Manager) setupPlatform(_ context.Context, _ model.TUNSettings, _ []string) error {
	return errors.New("TUN mode is only supported on Linux, Windows, and macOS")
}

func (m *Manager) cleanupPlatform() error {
	m.mu.Lock()
	m.active = false
	m.mu.Unlock()
	return nil
}
