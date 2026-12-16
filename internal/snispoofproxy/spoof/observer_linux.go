//go:build linux

package spoof

import (
	"context"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func startInboundObserver(ctx context.Context, targetIP string, targetPort uint16, _ EngineOptions) (*inboundObserver, error) {
	tcpFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open SOCK_RAW(IPPROTO_TCP) observer: %w", err)
	}
	icmpFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		_ = unix.Close(tcpFD)
		return nil, fmt.Errorf("open SOCK_RAW(IPPROTO_ICMP) observer: %w", err)
	}

	tv := unix.Timeval{Sec: 0, Usec: 200_000}
	_ = unix.SetsockoptTimeval(tcpFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(icmpFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	var targetIPv4 [4]byte
	if parsed := net.ParseIP(targetIP).To4(); parsed != nil {
		copy(targetIPv4[:], parsed)
	}

	obs := &inboundObserver{
		ports:  make(map[uint16]portObservation),
		stopCh: make(chan struct{}),
		closeFn: func() {
			_ = unix.Close(tcpFD)
			_ = unix.Close(icmpFD)
		},
	}

	readLoop := func(fd int, filterTCP bool) {
		defer obs.wg.Done()
		buf := make([]byte, 65535)
		for {
			select {
			case <-obs.stopCh:
				return
			case <-ctx.Done():
				return
			default:
			}
			n, _, rerr := unix.Recvfrom(fd, buf, 0)
			if rerr != nil {
				if rerr == unix.EAGAIN || rerr == unix.EWOULDBLOCK || rerr == unix.EINTR {
					continue
				}
				return
			}
			if n < 20 {
				continue
			}
			if filterTCP {
				// Quick filter by source IP and source port to ignore unrelated host traffic.
				if targetIPv4 != [4]byte{} && (buf[12] != targetIPv4[0] || buf[13] != targetIPv4[1] || buf[14] != targetIPv4[2] || buf[15] != targetIPv4[3]) {
					continue
				}
				ihl := int(buf[0]&0x0f) * 4
				if ihl < 20 || n < ihl+4 {
					continue
				}
				srcPort := uint16(buf[ihl])<<8 | uint16(buf[ihl+1])
				if srcPort != targetPort {
					continue
				}
			}
			obs.recordPacket(buf[:n])
		}
	}

	obs.wg.Add(2)
	go readLoop(tcpFD, true)
	go readLoop(icmpFD, false)

	return obs, nil
}
