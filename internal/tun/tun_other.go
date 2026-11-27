//go:build !linux

package tun

import (
	"context"
	"errors"
	"runtime"

	"c2ray/internal/model"
)

func detectCapabilities() Capabilities {
	return Capabilities{
		Supported: false,
		OS:        runtime.GOOS,
		Reason:    "Container TUN mode requires Linux with CAP_NET_ADMIN and /dev/net/tun",
	}
}

func (m *Manager) setupPlatform(_ context.Context, _ model.TUNSettings, _ []string) error {
	return errors.New("TUN mode is only supported in Linux containers")
}

func (m *Manager) cleanupPlatform() error {
	m.mu.Lock()
	m.active = false
	m.mu.Unlock()
	return nil
}
