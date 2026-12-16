//go:build linux

package proxy

import (
	"net"
	"syscall"
)

// SpoofMarkBit is set temporarily on the upstream TCP socket while sending the initial
// ClientHello so Linux nftables/iptables only queues ClientHello packets into NFQUEUE.
const SpoofMarkBit = 0x4000

func setConnMark(conn net.Conn, mark int) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return setErr
}
