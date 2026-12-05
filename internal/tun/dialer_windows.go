//go:build windows

package tun

import (
	"encoding/binary"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf   int32 = 31
	ipv6UnicastIf int   = 31
)

func bypassSocketControl(info BypassInfo) func(network, address string, c syscall.RawConn) error {
	if info.PhysicalIfIndex == 0 {
		return nil
	}
	ifIndex := info.PhysicalIfIndex
	return func(network, address string, c syscall.RawConn) error {
		if host, _, err := net.SplitHostPort(address); err == nil && isLoopbackHost(host) {
			return nil
		}
		var setErr error
		if err := c.Control(func(fd uintptr) {
			handle := windows.Handle(fd)
			isV6 := strings.HasSuffix(network, "6")
			if !isV6 {
				if host, _, err := net.SplitHostPort(address); err == nil {
					if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
						isV6 = true
					}
				}
			}
			if isV6 {
				// IPV6_UNICAST_IF uses host byte order on Windows.
				setErr = windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, ipv6UnicastIf, int(ifIndex))
				return
			}
			// IP_UNICAST_IF requires network byte order (big-endian) on Windows.
			var be [4]byte
			binary.BigEndian.PutUint32(be[:], ifIndex)
			setErr = windows.Setsockopt(handle, windows.IPPROTO_IP, ipUnicastIf, &be[0], 4)
		}); err != nil {
			return err
		}
		return setErr
	}
}
