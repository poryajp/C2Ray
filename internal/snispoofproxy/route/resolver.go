package route

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"c2ray/internal/snispoofproxy/config"
)

// LookupIPFunc abstracts DNS IP resolution for testing.
type LookupIPFunc func(ctx context.Context, network, host string) ([]net.IP, error)

// Result describes a resolved upstream IPv4:port destination and which stage provided it.
type Result struct {
	Address string
	Source  string // "config", "dns", "dns-cache", or "fallback"
}

// Resolver resolves an SNI hostname to an upstream IPv4:port using:
//  1. Static destinations map (case-insensitive SNI match; hostnames are resolved to IPv4 once and cached)
//  2. Optional DNS lookup (IPv4 first, cached per-process)
//  3. Static fallback (resolved to IPv4 once and cached if it is a hostname)
type Resolver struct {
	destinations map[string]string
	fbMu         sync.RWMutex
	fallback     string
	dnsEnabled   bool
	dnsTimeout   time.Duration
	lookupIP     LookupIPFunc
	cache        sync.Map // map[string]string (lowercased host:port -> ipv4:port)
}

// SetFallback atomically updates the fallback upstream host:port (used by scan-sni per-candidate targeting).
func (r *Resolver) SetFallback(addr string) error {
	normFB, err := config.NormalizeHostPort(addr, "443")
	if err != nil {
		return fmt.Errorf("invalid fallback %q: %w", addr, err)
	}
	r.fbMu.Lock()
	r.fallback = normFB
	r.fbMu.Unlock()
	return nil
}

func (r *Resolver) getFallback() string {
	r.fbMu.RLock()
	fb := r.fallback
	r.fbMu.RUnlock()
	return fb
}

// NewResolver constructs a Resolver, normalizing destination and fallback addresses.
func NewResolver(
	destinations map[string]string,
	fallback string,
	dnsEnabled bool,
	dnsTimeout time.Duration,
	lookupIP LookupIPFunc,
) (*Resolver, error) {
	norm := make(map[string]string, len(destinations))
	for k, v := range destinations {
		nk := strings.ToLower(strings.TrimSpace(k))
		if nk == "" {
			continue
		}
		nv, err := config.NormalizeHostPort(v, "443")
		if err != nil {
			return nil, fmt.Errorf("invalid destination for %q (%q): %w", k, v, err)
		}
		norm[nk] = nv
	}

	var normFB string
	if strings.TrimSpace(fallback) != "" {
		var err error
		normFB, err = config.NormalizeHostPort(fallback, "443")
		if err != nil {
			return nil, fmt.Errorf("invalid fallback %q: %w", fallback, err)
		}
	}

	if dnsTimeout <= 0 {
		dnsTimeout = 2 * time.Second
	}
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupIP
	}

	return &Resolver{
		destinations: norm,
		fallback:     normFB,
		dnsEnabled:   dnsEnabled,
		dnsTimeout:   dnsTimeout,
		lookupIP:     lookupIP,
	}, nil
}

// Resolve determines the target IPv4:port for the given SNI hostname.
func (r *Resolver) Resolve(ctx context.Context, sni string) (Result, error) {
	key := strings.ToLower(strings.TrimSpace(sni))

	// 1. Static config map (resolving any hostname value to IPv4 once and caching it).
	if key != "" {
		if target, ok := r.destinations[key]; ok {
			addr, err := r.ensureIPv4Addr(ctx, target)
			if err != nil {
				return Result{}, fmt.Errorf("resolve configured target %q for %q: %w", target, sni, err)
			}
			return Result{Address: addr, Source: "config"}, nil
		}
	}

	// 2. DNS lookup for unknown SNI (with per-process sync.Map cache).
	var dnsErr error
	if r.dnsEnabled && key != "" {
		if cached, ok := r.cache.Load("sni:" + key); ok {
			return Result{Address: cached.(string), Source: "dns-cache"}, nil
		}

		ipStr, err := r.lookupFirstIPv4(ctx, key)
		if err == nil {
			addr := net.JoinHostPort(ipStr, "443")
			r.cache.Store("sni:"+key, addr)
			return Result{Address: addr, Source: "dns"}, nil
		}
		dnsErr = err
	}

	// 3. Fallback
	if fb := r.getFallback(); fb != "" {
		addr, err := r.ensureIPv4Addr(ctx, fb)
		if err != nil {
			return Result{}, fmt.Errorf("resolve fallback %q: %w", fb, err)
		}
		return Result{Address: addr, Source: "fallback"}, nil
	}

	if dnsErr != nil {
		return Result{}, fmt.Errorf("cannot resolve destination for %q (dns failed: %w; no fallback configured)", sni, dnsErr)
	}
	return Result{}, fmt.Errorf("cannot resolve destination for %q (not in destinations, dns disabled, no fallback)", sni)
}

// Fallback returns the configured fallback IPv4:port or an error if none is configured.
func (r *Resolver) Fallback(ctx context.Context) (string, error) {
	fb := r.getFallback()
	if fb == "" {
		return "", fmt.Errorf("no fallback destination configured")
	}
	return r.ensureIPv4Addr(ctx, fb)
}

func (r *Resolver) ensureIPv4Addr(ctx context.Context, hostPort string) (string, error) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return net.JoinHostPort(v4.String(), port), nil
		}
		return hostPort, nil
	}

	cacheKey := "host:" + strings.ToLower(host) + ":" + port
	if cached, ok := r.cache.Load(cacheKey); ok {
		return cached.(string), nil
	}
	ipStr, err := r.lookupFirstIPv4(ctx, host)
	if err != nil {
		return "", err
	}
	resolved := net.JoinHostPort(ipStr, port)
	r.cache.Store(cacheKey, resolved)
	return resolved, nil
}

func (r *Resolver) lookupFirstIPv4(ctx context.Context, host string) (string, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, r.dnsTimeout)
	defer cancel()

	ips, err := r.lookupIP(dnsCtx, "ip4", host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("no A records for %q", host)
}
