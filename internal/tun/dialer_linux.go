//go:build linux

package tun

import (
	"net"
	"syscall"
)

func bypassSocketControl(info BypassInfo) func(network, address string, c syscall.RawConn) error {
	if info.SOMark <= 0 {
		return nil
	}
	mark := info.SOMark
	return func(network, address string, c syscall.RawConn) error {
		if host, _, err := net.SplitHostPort(address); err == nil && isLoopbackHost(host) {
			return nil
		}
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return setErr
	}
}
