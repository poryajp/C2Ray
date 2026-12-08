//go:build linux

package dnstunnel

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func socketControlWithMark(soMark int) func(network, address string, c syscall.RawConn) error {
	if soMark <= 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, soMark)
		}); err != nil {
			return err
		}
		return sockErr
	}
}
