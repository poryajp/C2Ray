package dnstunnel

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getlantern/soar"

	"c2ray/internal/model"
)

// parseSoarPublicKey decodes a 32-byte Ed25519 public key from base64, raw base64, base64url, or hex.
func parseSoarPublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("soar public key is required")
	}

	decoders := []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		hex.DecodeString,
	}
	for _, dec := range decoders {
		if b, err := dec(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, fmt.Errorf("invalid soar public key (expected 32-byte Ed25519 key in base64 or hex)")
}

// fileResolverCache implements soar.ResolverCache backed by a JSON file.
type fileResolverCache struct {
	mu   sync.Mutex
	path string
}

func newFileResolverCache(path string) *fileResolverCache {
	return &fileResolverCache{path: path}
}

func (c *fileResolverCache) Load() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := os.ReadFile(c.path)
	if err != nil {
		return nil
	}
	var list []string
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	return NormalizeResolverList(list)
}

func (c *fileResolverCache) Store(resolvers []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	norm := NormalizeResolverList(resolvers)
	b, err := json.Marshal(norm)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(c.path), 0o755)
	_ = os.WriteFile(c.path, b, 0o600)
}

func buildNormalizedSoarConfig(cfg *model.DNSTunnelProfileConfig) model.SoarConfig {
	s := model.SoarConfig{
		Preset:               "default",
		Transport:            "auto",
		Country:              "IR",
		DiscoveryWant:        2,
		DiscoveryConcurrency: 2,
		DiscoveryPaceMs:      1000,
		SafeQName:            101,
		MaxQName:             253,
		MaxAnswer:            1232,
		HoldMs:               500,
		MaxInflight:          128,
		MaxPathWindow:        32,
		MaxStreams:           128,
		StreamWindowKiB:      256,
		SendBufferKiB:        64,
		SessionIdleSeconds:   90,
		DialTimeoutSeconds:   90,
	}
	if cfg != nil && cfg.Soar != nil {
		in := cfg.Soar
		switch strings.ToLower(strings.TrimSpace(in.Preset)) {
		case "conservative":
			s.Preset = "conservative"
			s.MaxInflight = 32
			s.MaxPathWindow = 8
			s.MaxAnswer = 512
			s.MaxQName = 101
			s.MaxStreams = 16
		case "fast":
			s.Preset = "fast"
			s.MaxInflight = 256
			s.MaxPathWindow = 64
		}
		if in.Transport != "" {
			switch strings.ToLower(strings.TrimSpace(in.Transport)) {
			case "auto", "on", "only", "off":
				s.Transport = strings.ToLower(strings.TrimSpace(in.Transport))
			}
		}
		s.Discovery = in.Discovery
		if strings.TrimSpace(in.Country) != "" {
			c := strings.ToUpper(strings.TrimSpace(in.Country))
			if c == "GLOBAL" {
				s.Country = ""
			} else {
				s.Country = c
			}
		} else if in.Discovery != nil {
			// Preserve explicit empty string if user chose GLOBAL
			s.Country = strings.TrimSpace(in.Country)
		}
		if in.DiscoveryWant > 0 {
			s.DiscoveryWant = clampInt(in.DiscoveryWant, 1, 32)
		}
		if in.DiscoveryConcurrency > 0 {
			s.DiscoveryConcurrency = clampInt(in.DiscoveryConcurrency, 1, 16)
		}
		if in.DiscoveryPaceMs > 0 {
			s.DiscoveryPaceMs = clampInt(in.DiscoveryPaceMs, 100, 5000)
		}
		if in.SampleRanges > 0 {
			s.SampleRanges = clampInt(in.SampleRanges, 0, 256)
		}
		if in.MaxQName > 0 {
			s.MaxQName = clampInt(in.MaxQName, 101, 253)
		}
		if in.SafeQName > 0 {
			s.SafeQName = clampInt(in.SafeQName, 101, s.MaxQName)
		}
		if in.MaxAnswer > 0 {
			s.MaxAnswer = clampInt(in.MaxAnswer, 512, 1232)
		}
		if in.HoldMs > 0 {
			s.HoldMs = clampInt(in.HoldMs, 100, 1500)
		}
		if in.MaxInflight > 0 {
			s.MaxInflight = clampInt(in.MaxInflight, 8, 1024)
		}
		if in.MaxPathWindow > 0 {
			s.MaxPathWindow = clampInt(in.MaxPathWindow, 2, 128)
		}
		if in.MaxStreams > 0 {
			s.MaxStreams = clampInt(in.MaxStreams, 8, 256)
		}
		if in.StreamWindowKiB > 0 {
			s.StreamWindowKiB = clampInt(in.StreamWindowKiB, 64, 1024)
		}
		if in.SendBufferKiB > 0 {
			s.SendBufferKiB = clampInt(in.SendBufferKiB, 32, 1024)
		}
		if in.SessionIdleSeconds > 0 {
			s.SessionIdleSeconds = clampInt(in.SessionIdleSeconds, 15, 110)
		}
		if in.DialTimeoutSeconds > 0 {
			s.DialTimeoutSeconds = clampInt(in.DialTimeoutSeconds, 5, 120)
		}
	}
	return s
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

type soarRunner struct {
	client     *soar.Client
	listener   net.Listener
	dialTO     time.Duration
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	onTelemetry func(established bool, paths []PathStat)
}

func startSoarRunner(
	ctx context.Context,
	p model.Profile,
	listenPort int,
	dnsDir string,
	soMark int,
	log *slog.Logger,
	onTelemetry func(established bool, paths []PathStat),
) (*soarRunner, error) {
	if p.Settings.DNSTunnel == nil {
		return nil, fmt.Errorf("missing dnstunnel settings")
	}
	cfg := p.Settings.DNSTunnel
	domains := cleanDomains(cfg.Domains)
	if len(domains) == 0 && p.Address != "" {
		domains = cleanDomains([]string{p.Address})
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("soar zone domain is required")
	}
	pubKey, err := parseSoarPublicKey(cfg.EncryptionKey)
	if err != nil {
		return nil, err
	}

	sc := buildNormalizedSoarConfig(cfg)
	discoveryEnabled := true
	if sc.Discovery != nil {
		discoveryEnabled = *sc.Discovery
	}
	resolvers := NormalizeResolverList(cfg.Resolvers)
	if len(resolvers) == 0 && !discoveryEnabled {
		resolvers = DefaultSeedResolvers()
	}

	cachePath := filepath.Join(dnsDir, fmt.Sprintf("soar_cache_%d.json", p.ID))
	soarCfg := soar.Config{
		Zone:          domains[0],
		ServerKey:     pubKey,
		Resolvers:     resolvers,
		SafeQName:     sc.SafeQName,
		MaxQName:      sc.MaxQName,
		Hold:          time.Duration(sc.HoldMs) * time.Millisecond,
		MaxInflight:   sc.MaxInflight,
		MaxPathWindow: sc.MaxPathWindow,
		MaxAnswer:     sc.MaxAnswer,
		StreamWindow:  uint64(sc.StreamWindowKiB) * 1024,
		SendBuffer:    sc.SendBufferKiB * 1024,
		MaxStreams:    sc.MaxStreams,
		SessionIdle:   time.Duration(sc.SessionIdleSeconds) * time.Second,
		TCP:           sc.Transport,
		Logger:        log,
		Discovery: soar.Discovery{
			Enabled:      discoveryEnabled,
			Country:      sc.Country,
			SampleRanges: sc.SampleRanges,
			Want:         sc.DiscoveryWant,
			Concurrency:  sc.DiscoveryConcurrency,
			Pace:         time.Duration(sc.DiscoveryPaceMs) * time.Millisecond,
			Cache:        newFileResolverCache(cachePath),
		},
	}

	if ctrl := socketControlWithMark(soMark); ctrl != nil {
		soarCfg.ListenPacket = func(lCtx context.Context, network, address string) (net.PacketConn, error) {
			lc := net.ListenConfig{Control: ctrl}
			return lc.ListenPacket(lCtx, network, address)
		}
		soarCfg.DialTCP = func(dCtx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second, Control: ctrl}
			return d.DialContext(dCtx, network, address)
		}
	}

	client, err := soar.NewClient(soarCfg)
	if err != nil {
		return nil, fmt.Errorf("init soar client: %w", err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("listen soar socks5 on 127.0.0.1:%d: %w", listenPort, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	r := &soarRunner{
		client:      client,
		listener:    ln,
		dialTO:      time.Duration(sc.DialTimeoutSeconds) * time.Second,
		cancel:      cancel,
		onTelemetry: onTelemetry,
	}

	r.wg.Add(2)
	go r.acceptLoop(runCtx)
	go r.telemetryLoop(runCtx)
	return r, nil
}

func (r *soarRunner) Close() error {
	r.cancel()
	var errs []error
	if r.listener != nil {
		if err := r.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if r.client != nil {
		if err := r.client.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	r.wg.Wait()
	return errors.Join(errs...)
}

func (r *soarRunner) telemetryLoop(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if r.onTelemetry == nil || r.client == nil {
				continue
			}
			rawStats := r.client.PathStats()
			paths := make([]PathStat, 0, len(rawStats))
			for _, ps := range rawStats {
				paths = append(paths, PathStat{
					Resolver:    ps.Resolver,
					Transport:   ps.Transport,
					Verified:    ps.Verified,
					Suspended:   ps.Suspended,
					RTTMs:       int(ps.RTT.Milliseconds()),
					LossRate:    ps.Loss,
					QNameBudget: ps.NameLen,
					CWnd:        int(ps.Window),
				})
			}
			r.onTelemetry(r.client.Established(), paths)
		}
	}
}

func (r *soarRunner) acceptLoop(ctx context.Context) {
	defer r.wg.Done()
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			r.handleSOCKS5Conn(ctx, c)
		}(conn)
	}
}

func (r *soarRunner) handleSOCKS5Conn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// RFC 1928 greeting: VER | NMETHODS | METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // Only CONNECT supported
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain name
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		buf := make([]byte, l[0])
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	_ = conn.SetDeadline(time.Time{})

	dialCtx, dialCancel := context.WithTimeout(ctx, r.dialTO)
	defer dialCancel()

	remote, err := r.client.DialContext(dialCtx, "tcp", target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, remote)
		done <- struct{}{}
	}()
	<-done
}
