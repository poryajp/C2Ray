package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const (
	bypassDNSCacheTTL     = 2 * time.Minute
	bypassDNSCacheMaxSize = 512
)

type cachedDNSRecord struct {
	ip        string
	expiresAt time.Time
}

// bypassSOCKSProxy is a lightweight loopback SOCKS5 server that resolves domains on the physical layer
// (via direct TCP/UDP DNS around TUN, never through OS DNS or FakeDNS) and forwards connections via
// the active physical bypass path (SO_MARK on Linux, Xray tun-bypass-in / PhysicalIfIndex on Windows/macOS).
type bypassSOCKSProxy struct {
	mgr       *Manager
	directDNS []string
	ln        net.Listener
	port      int
	baseCtx   context.Context
	cancel    context.CancelFunc

	cacheMu  sync.Mutex
	dnsCache map[string]cachedDNSRecord
}

func newBypassSOCKSProxy(mgr *Manager, directDNS []string) (*bypassSOCKSProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen bypass socks proxy: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		return nil, errors.New("bypass socks proxy missing TCP port")
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &bypassSOCKSProxy{
		mgr:       mgr,
		directDNS: append([]string(nil), directDNS...),
		ln:        ln,
		port:      tcpAddr.Port,
		baseCtx:   ctx,
		cancel:    cancel,
		dnsCache:  make(map[string]cachedDNSRecord),
	}
	go p.serve()
	return p, nil
}

func (p *bypassSOCKSProxy) Port() int {
	if p == nil {
		return 0
	}
	return p.port
}

func (p *bypassSOCKSProxy) Close() error {
	if p == nil {
		return nil
	}
	p.cancel()
	if p.ln != nil {
		return p.ln.Close()
	}
	return nil
}

func (p *bypassSOCKSProxy) serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if p.baseCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go p.handleConn(conn)
	}
}

func (p *bypassSOCKSProxy) handleConn(client net.Conn) {
	defer client.Close()

	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuthSupported := false
	for _, m := range methods {
		if m == 0x00 {
			noAuthSupported = true
			break
		}
	}
	if !noAuthSupported {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // Only CMD_CONNECT is needed
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	isDomain := false
	switch req[3] {
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(client, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03: // Domain
		var lenBuf [1]byte
		if _, err := io.ReadFull(client, lenBuf[:]); err != nil {
			return
		}
		dLen := int(lenBuf[0])
		if dLen == 0 {
			_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		dom := make([]byte, dLen)
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		host = strings.TrimSpace(string(dom))
		isDomain = net.ParseIP(strings.Trim(host, "[]")) == nil
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(client, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if host == "" || port <= 0 {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	remote, err := p.dialTarget(p.baseCtx, host, port, isDomain)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	_ = client.SetDeadline(time.Time{})
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	errCh := make(chan error, 2)
	go func() {
		_, cpErr := io.Copy(remote, client)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- cpErr
	}()
	go func() {
		_, cpErr := io.Copy(client, remote)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- cpErr
	}()
	<-errCh
	// Closing both via defers ensures the second goroutine unblocks cleanly.
	_ = remote.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_ = client.SetDeadline(time.Now().Add(50 * time.Millisecond))
	<-errCh
}

func (p *bypassSOCKSProxy) lookupCachedDNS(host string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(host))
	now := time.Now()
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	rec, ok := p.dnsCache[key]
	if !ok {
		return "", false
	}
	if now.After(rec.expiresAt) {
		delete(p.dnsCache, key)
		return "", false
	}
	return rec.ip, true
}

func (p *bypassSOCKSProxy) storeCachedDNS(host, ip string) {
	if host == "" || ip == "" {
		return
	}
	key := strings.ToLower(strings.TrimSpace(host))
	now := time.Now()
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if len(p.dnsCache) >= bypassDNSCacheMaxSize {
		for k, v := range p.dnsCache {
			if now.After(v.expiresAt) {
				delete(p.dnsCache, k)
			}
		}
		if len(p.dnsCache) >= bypassDNSCacheMaxSize {
			for k := range p.dnsCache {
				delete(p.dnsCache, k)
				break
			}
		}
	}
	p.dnsCache[key] = cachedDNSRecord{
		ip:        ip,
		expiresAt: now.Add(bypassDNSCacheTTL),
	}
}

func (p *bypassSOCKSProxy) dialTarget(ctx context.Context, host string, port int, isDomain bool) (net.Conn, error) {
	cleanHost := strings.Trim(host, "[]")
	portStr := strconv.Itoa(port)
	if isLoopbackHost(cleanHost) {
		d := &net.Dialer{Timeout: 10 * time.Second}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(cleanHost, portStr))
	}

	info := p.mgr.BypassInfo()
	targetHost := cleanHost
	if isDomain {
		if cachedIP, ok := p.lookupCachedDNS(cleanHost); ok {
			targetHost = cachedIP
		} else {
			dnsCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			var resolved string
			var rErr error
			switch {
			case runtime.GOOS == "linux" && info.Active && info.SOMark > 0:
				resolved, rErr = resolveHostDirect(dnsCtx, cleanHost, info, p.directDNS)
			case info.SOCKSPort > 0:
				resolved, rErr = resolveHostViaSOCKS5(dnsCtx, info.SOCKSPort, cleanHost, p.directDNS)
			case info.PhysicalIfIndex > 0:
				resolved, rErr = resolveHostDirect(dnsCtx, cleanHost, info, p.directDNS)
			default:
				resolved, rErr = resolveHostDirect(dnsCtx, cleanHost, info, p.directDNS)
			}
			cancel()
			if rErr != nil {
				return nil, rErr
			}
			targetHost = resolved
			p.storeCachedDNS(cleanHost, resolved)
		}
	}

	targetAddr := net.JoinHostPort(targetHost, portStr)

	if runtime.GOOS == "linux" && info.Active && info.SOMark > 0 {
		d := &net.Dialer{
			Timeout: 15 * time.Second,
			Control: bypassSocketControl(info),
		}
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	if info.SOCKSPort > 0 {
		dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", info.SOCKSPort), nil, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, err
		}
		dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			return cd.DialContext(dialCtx, "tcp", targetAddr)
		}
		return dialer.Dial("tcp", targetAddr)
	}

	if info.PhysicalIfIndex > 0 {
		d := &net.Dialer{
			Timeout: 15 * time.Second,
			Control: bypassSocketControl(info),
		}
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	d := &net.Dialer{Timeout: 15 * time.Second}
	return d.DialContext(ctx, "tcp", targetAddr)
}
