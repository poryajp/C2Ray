//go:build !linux

package dnstunnel

import "syscall"

func socketControlWithMark(_ int) func(network, address string, c syscall.RawConn) error {
	return nil
}
