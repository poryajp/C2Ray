package tun

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func collectDirectDNSAddrs(directDNS []string) []string {
	var addrs []string
	seen := map[string]bool{}
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		// Only accept literal IP or IP:port endpoints so DNS lookups never recurse.
		host := s
		port := "53"
		if h, p, err := net.SplitHostPort(s); err == nil && h != "" && p != "" {
			host = h
			port = p
		}
		host = strings.Trim(host, "[]")
		ip := net.ParseIP(host)
		if ip == nil {
			return
		}
		canon := net.JoinHostPort(ip.String(), port)
		if !seen[canon] {
			seen[canon] = true
			addrs = append(addrs, canon)
		}
	}

	for _, entry := range directDNS {
		add(entry)
	}
	add("8.8.8.8:53")
	add("1.1.1.1:53")
	return addrs
}

func isUsableResolvedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	// Reject Xray FakeDNS pool (198.18.0.0/15) if OS DNS ever leaks into resolver.
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
		return false
	}
	return true
}

func firstUsableResolvedIP(ips []net.IPAddr, host string) (string, error) {
	for _, entry := range ips {
		if isUsableResolvedIP(entry.IP) && entry.IP.To4() != nil {
			return entry.IP.String(), nil
		}
	}
	for _, entry := range ips {
		if isUsableResolvedIP(entry.IP) {
			return entry.IP.String(), nil
		}
	}
	return "", fmt.Errorf("no IP addresses resolved for %s", host)
}

func resolveHostViaSOCKS5(ctx context.Context, socksPort int, host string, directDNS []string) (string, error) {
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		return "", err
	}
	dnsAddrs := collectDirectDNSAddrs(directDNS)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			var lastErr error
			for _, dnsAddr := range dnsAddrs {
				if dCtx.Err() != nil {
					return nil, dCtx.Err()
				}
				if cd, ok := dialer.(proxy.ContextDialer); ok {
					conn, err := cd.DialContext(dCtx, "tcp", dnsAddr)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				} else {
					conn, err := dialer.Dial("tcp", dnsAddr)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("no direct DNS servers available")
			}
			return nil, lastErr
		},
	}

	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	return firstUsableResolvedIP(ips, host)
}

func resolveHostDirect(ctx context.Context, host string, info BypassInfo, directDNS []string) (string, error) {
	dnsAddrs := collectDirectDNSAddrs(directDNS)
	control := bypassSocketControl(info)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			netw := "udp"
			if strings.HasPrefix(strings.ToLower(network), "tcp") {
				netw = "tcp"
			}
			d := &net.Dialer{
				Timeout: 3 * time.Second,
				Control: control,
			}
			var lastErr error
			for _, dnsAddr := range dnsAddrs {
				if dCtx.Err() != nil {
					return nil, dCtx.Err()
				}
				conn, err := d.DialContext(dCtx, netw, dnsAddr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("no direct DNS servers available")
			}
			return nil, lastErr
		},
	}

	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	return firstUsableResolvedIP(ips, host)
}

// DialBypassTCP connects to addr while bypassing an active TUN interface and measures the TCP handshake RTT.
func DialBypassTCP(ctx context.Context, addr string, timeout time.Duration, info BypassInfo, directDNS []string) (net.Conn, time.Duration, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		d := &net.Dialer{Timeout: timeout}
		start := time.Now()
		c, dialErr := d.DialContext(ctx, "tcp", addr)
		return c, time.Since(start), dialErr
	}
	cleanHost := strings.Trim(host, "[]")

	if !info.Active || isLoopbackHost(cleanHost) {
		d := &net.Dialer{Timeout: timeout}
		start := time.Now()
		c, dialErr := d.DialContext(ctx, "tcp", addr)
		return c, time.Since(start), dialErr
	}

	if runtime.GOOS == "linux" && info.SOMark > 0 {
		targetHost := cleanHost
		if net.ParseIP(targetHost) == nil {
			dnsCtx, cancel := context.WithTimeout(ctx, timeout)
			resolved, rErr := resolveHostDirect(dnsCtx, targetHost, info, directDNS)
			cancel()
			if rErr != nil {
				return nil, 0, rErr
			}
			targetHost = resolved
		}
		d := &net.Dialer{
			Timeout: timeout,
			Control: bypassSocketControl(info),
		}
		start := time.Now()
		c, dialErr := d.DialContext(ctx, "tcp", net.JoinHostPort(targetHost, port))
		return c, time.Since(start), dialErr
	}

	if info.SOCKSPort > 0 {
		targetHost := cleanHost
		if net.ParseIP(targetHost) == nil {
			dnsCtx, cancel := context.WithTimeout(ctx, timeout)
			resolved, rErr := resolveHostViaSOCKS5(dnsCtx, info.SOCKSPort, targetHost, directDNS)
			cancel()
			if rErr != nil {
				return nil, 0, rErr
			}
			targetHost = resolved
		}
		dialer, dErr := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", info.SOCKSPort), nil, &net.Dialer{Timeout: timeout})
		if dErr != nil {
			return nil, 0, dErr
		}
		targetAddr := net.JoinHostPort(targetHost, port)
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		var c net.Conn
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			c, err = cd.DialContext(dialCtx, "tcp", targetAddr)
		} else {
			c, err = dialer.Dial("tcp", targetAddr)
		}
		return c, time.Since(start), err
	}

	if info.PhysicalIfIndex > 0 {
		targetHost := cleanHost
		if net.ParseIP(targetHost) == nil {
			dnsCtx, cancel := context.WithTimeout(ctx, timeout)
			resolved, rErr := resolveHostDirect(dnsCtx, targetHost, info, directDNS)
			cancel()
			if rErr != nil {
				return nil, 0, rErr
			}
			targetHost = resolved
		}
		d := &net.Dialer{
			Timeout: timeout,
			Control: bypassSocketControl(info),
		}
		start := time.Now()
		c, dialErr := d.DialContext(ctx, "tcp", net.JoinHostPort(targetHost, port))
		return c, time.Since(start), dialErr
	}

	d := &net.Dialer{Timeout: timeout}
	start := time.Now()
	c, dialErr := d.DialContext(ctx, "tcp", addr)
	return c, time.Since(start), dialErr
}
