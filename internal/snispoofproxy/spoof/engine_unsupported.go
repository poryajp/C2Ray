//go:build !windows && !linux

package spoof

import (
	"context"
	"errors"
	"log/slog"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

type platformEngine struct{}

// CleanupStaleFirewall is a no-op on unsupported platforms.
func CleanupStaleFirewall() {}

// NewEngine returns an unsupported OS error on platforms other than Windows and Linux.
func NewEngine(
	_ context.Context,
	_ []uint16,
	_ config.SpoofConfig,
	_ packet.DropSpec,
	_ *decoy.Generator,
	_ bool,
	_ EngineOptions,
	_ *slog.Logger,
) (*Engine, error) {
	return nil, errors.New("SNI-spoof engine is only supported on Windows and Linux")
}

// Close is a no-op on unsupported platforms.
func (e *Engine) Close() error {
	return nil
}

func startInboundObserver(_ context.Context, _ string, _ uint16, _ EngineOptions) (*inboundObserver, error) {
	return nil, errors.New("SNI-spoof inbound observer is only supported on Windows and Linux")
}
