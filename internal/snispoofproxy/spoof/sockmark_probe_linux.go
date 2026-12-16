//go:build linux

package spoof

import (
	"net"
	"syscall"
)

const probeSpoofMarkBit = 0x4000

func setProbeSocketMark(conn net.Conn, mark int) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
	})
}
