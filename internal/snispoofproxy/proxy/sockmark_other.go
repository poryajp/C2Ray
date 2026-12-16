//go:build !linux

package proxy

import "net"

// SpoofMarkBit is unused on non-Linux platforms.
const SpoofMarkBit = 0x4000

func setConnMark(_ net.Conn, _ int) error {
	return nil
}
