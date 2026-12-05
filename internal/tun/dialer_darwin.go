//go:build darwin

package tun

import (
	"net"
	"strings"
	"syscall"
)

const (
	ipBoundIf   = 25  // IP_BOUND_IF on macOS
	ipv6BoundIf = 125 // IPV6_BOUND_IF on macOS
)

func bypassSocketControl(info BypassInfo) func(network, address string, c syscall.RawConn) error {
	if info.PhysicalIfIndex == 0 {
		return nil
	}
	ifIndex := int(info.PhysicalIfIndex)
	return func(network, address string, c syscall.RawConn) error {
		if host, _, err := net.SplitHostPort(address); err == nil && isLoopbackHost(host) {
			return nil
		}
		var setErr error
		if err := c.Control(func(fd uintptr) {
			isV6 := strings.HasSuffix(network, "6")
			if !isV6 {
				if host, _, err := net.SplitHostPort(address); err == nil {
					if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
						isV6 = true
					}
				}
			}
			if isV6 {
				setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIf, ifIndex)
				return
			}
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, ifIndex)
		}); err != nil {
			return err
		}
		return setErr
	}
}
