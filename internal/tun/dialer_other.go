//go:build !linux && !windows && !darwin

package tun

import "syscall"

func bypassSocketControl(_ BypassInfo) func(network, address string, c syscall.RawConn) error {
	return nil
}
