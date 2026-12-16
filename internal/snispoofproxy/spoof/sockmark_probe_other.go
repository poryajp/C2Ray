//go:build !linux

package spoof

import "net"

const probeSpoofMarkBit = 0x4000

func setProbeSocketMark(_ net.Conn, _ int) {}
