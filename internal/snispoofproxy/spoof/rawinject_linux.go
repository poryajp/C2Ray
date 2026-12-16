//go:build linux

package spoof

import (
	"fmt"
	"net/netip"
	"sync"

	"golang.org/x/sys/unix"
)

type rawInjector struct {
	mu     sync.Mutex
	fd     int
	closed bool
}

func newRawInjector(baseMark int) (*rawInjector, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("open SOCK_RAW(IPPROTO_RAW): %w (CAP_NET_RAW required)", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set IP_HDRINCL: %w", err)
	}
	// Preserve baseMark (e.g. TUN fwmark 255) WITHOUT probeSpoofMarkBit (0x4000) so
	// injected decoy packets bypass TUN if active and NEVER re-enter NFQUEUE.
	cleanMark := baseMark &^ probeSpoofMarkBit
	if cleanMark > 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, cleanMark); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("set raw SO_MARK=%d: %w", cleanMark, err)
		}
	}
	return &rawInjector{fd: fd}, nil
}

func (r *rawInjector) Send(pkt []byte, dstIP netip.Addr) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return unix.EBADF
	}
	sa := &unix.SockaddrInet4{Addr: dstIP.As4()}
	return unix.Sendto(r.fd, pkt, 0, sa)
}

func (r *rawInjector) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return unix.Close(r.fd)
}
