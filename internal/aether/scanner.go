package aether

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

// ScanResult holds the endpoint(s) discovered by an Aether endpoint scan.
type ScanResult struct {
	Endpoint      string `json:"endpoint"`
	InnerEndpoint string `json:"inner_endpoint,omitempty"`
	ExitCountry   string `json:"exit_country,omitempty"`
	Protocol      string `json:"protocol"`
	DurationMS    int64  `json:"duration_ms"`
}

// ScanEvent is broadcast over WebSocket while an Aether endpoint scan runs.
type ScanEvent struct {
	Running   bool        `json:"running"`
	Done      bool        `json:"done"`
	Cancelled bool        `json:"cancelled"`
	Line      string      `json:"line,omitempty"`
	Result    *ScanResult `json:"result,omitempty"`
	Error     string      `json:"error,omitempty"`
}

var (
	masqueGatewayRe      = regexp.MustCompile(`selected MASQUE gateway (\S+)`)
	wireguardEndpointRe  = regexp.MustCompile(`selected WireGuard endpoint (\S+)`)
	goolHopsRe           = regexp.MustCompile(`using cloudflare edge (\S+) \(outer\) and (\S+) \(inner\)`)
	mimHopsRe            = regexp.MustCompile(`masque-in-masque ready: (\S+) \(outer\) and (\S+) \(inner\)`)
	goolOverMasqueRe     = regexp.MustCompile(`gool ready: masque (\S+) carries wireguard (\S+)`)
	exitAcceptedRe       = regexp.MustCompile(`exit location (\S+) accepted`)
	exitRejectedRe       = regexp.MustCompile(`exit location (\S+) rejected`)
)

// ParseScanLine extracts an endpoint (and inner hop for two-hop protocols) from an Aether stdout info line.
func ParseScanLine(protocol, line string) (ScanResult, bool) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "gool":
		if m := goolHopsRe.FindStringSubmatch(line); len(m) == 3 {
			return ScanResult{Endpoint: cleanEndpointToken(m[1]), InnerEndpoint: cleanEndpointToken(m[2]), Protocol: "gool"}, true
		}
	case "mim":
		if m := mimHopsRe.FindStringSubmatch(line); len(m) == 3 {
			return ScanResult{Endpoint: cleanEndpointToken(m[1]), InnerEndpoint: cleanEndpointToken(m[2]), Protocol: "mim"}, true
		}
	case "wg-over-masque":
		if m := goolOverMasqueRe.FindStringSubmatch(line); len(m) == 3 {
			return ScanResult{Endpoint: cleanEndpointToken(m[1]), InnerEndpoint: cleanEndpointToken(m[2]), Protocol: "wg-over-masque"}, true
		}
	case "wg", "wireguard":
		if m := wireguardEndpointRe.FindStringSubmatch(line); len(m) == 2 {
			return ScanResult{Endpoint: cleanEndpointToken(m[1]), Protocol: "wg"}, true
		}
	default: // masque
		if m := masqueGatewayRe.FindStringSubmatch(line); len(m) == 2 {
			return ScanResult{Endpoint: cleanEndpointToken(m[1]), Protocol: "masque"}, true
		}
	}
	return ScanResult{}, false
}

func cleanEndpointToken(tok string) string {
	return strings.TrimRight(strings.TrimSpace(tok), ",.;)")
}

// Scanner executes one cancellable Aether endpoint scan at a time.
type Scanner struct {
	binPathFn func() string
	aetherDir string
	onEvent   func(ScanEvent)

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
}

// NewScanner allocates a reusable Aether endpoint scanner.
func NewScanner(binPathFn func() string, aetherDir string, onEvent func(ScanEvent)) *Scanner {
	return &Scanner{
		binPathFn: binPathFn,
		aetherDir: aetherDir,
		onEvent:   onEvent,
	}
}

// Running reports whether an endpoint scan is currently active.
func (s *Scanner) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Cancel aborts any active scan.
func (s *Scanner) Cancel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.cancel == nil {
		return false
	}
	s.cancel()
	return true
}

// ScanOptions controls how an Aether endpoint scan routes its outbound probes.
type ScanOptions struct {
	UpstreamURL string
	SOMark      int
}

// Scan runs Aether with ScanOnly=true until a valid working endpoint (matching exit_loc if set) is found.
func (s *Scanner) Scan(ctx context.Context, p model.Profile, upstreamURL string) (*ScanResult, error) {
	return s.ScanWithOptions(ctx, p, ScanOptions{UpstreamURL: upstreamURL})
}

// ScanWithOptions runs Aether with ScanOnly=true using optional upstream proxy or Linux SO_MARK bypass.
func (s *Scanner) ScanWithOptions(ctx context.Context, p model.Profile, opts ScanOptions) (*ScanResult, error) {
	binPath := s.binPathFn()
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	if _, err := os.Stat(binPath); err != nil {
		return nil, errors.New("aether binary is not installed; install it in Core tab first")
	}
	aetherDir := s.aetherDir
	if abs, err := filepath.Abs(aetherDir); err == nil {
		aetherDir = abs
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil, errors.New("an Aether endpoint scan is already running")
	}
	scanCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	s.running = true
	s.cancel = cancel
	s.mu.Unlock()

	defer func() {
		cancel()
		s.mu.Lock()
		s.running = false
		s.cancel = nil
		s.mu.Unlock()
	}()

	port, err := findFreeLoopbackPort()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(aetherDir, 0o755); err != nil {
		return nil, err
	}

	ac := NormalizeConfig(p)
	args, err := BuildArgs(p, RunOptions{
		ListenPort:  port,
		ConfigPath:  filepath.Join(aetherDir, BaseConfigFile),
		UpstreamURL: opts.UpstreamURL,
		SOMark:      opts.SOMark,
		LogLevel:    "info",
		ScanOnly:    true,
	})
	if err != nil {
		return nil, err
	}

	s.emit(ScanEvent{Running: true, Line: fmt.Sprintf("Starting %s scan (%s)...", strings.ToUpper(ac.Protocol), ac.ScanMode)})

	started := time.Now()
	cmd := exec.CommandContext(scanCtx, binPath, args...)
	cmd.Dir = aetherDir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		s.emit(ScanEvent{Done: true, Error: err.Error()})
		return nil, fmt.Errorf("start aether scan: %w", err)
	}

	exitRuled := strings.TrimSpace(ac.ExitLoc) != "" && ac.Protocol != "mim" && ac.Protocol != "wg-over-masque"
	var pending *ScanResult
	var finalRes *ScanResult
	var lastErrLine string

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 32*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		s.emit(ScanEvent{Running: true, Line: line})

		if strings.Contains(strings.ToLower(line), "error") {
			lastErrLine = line
		}

		if res, ok := ParseScanLine(ac.Protocol, line); ok {
			res.DurationMS = time.Since(started).Milliseconds()
			if !exitRuled {
				finalRes = &res
				break
			}
			pending = &res
		}
		if exitRuled {
			if m := exitAcceptedRe.FindStringSubmatch(line); len(m) == 2 && pending != nil {
				pending.ExitCountry = m[1]
				pending.DurationMS = time.Since(started).Milliseconds()
				finalRes = pending
				break
			}
			if exitRejectedRe.MatchString(line) {
				pending = nil
			}
		}
	}

	// Terminate the scan subprocess immediately once found or stopped.
	cancel()
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()

	if finalRes != nil {
		s.emit(ScanEvent{Done: true, Result: finalRes})
		return finalRes, nil
	}
	if ctx.Err() != nil {
		s.emit(ScanEvent{Done: true, Cancelled: true, Error: "scan cancelled"})
		return nil, context.Canceled
	}
	errMsg := "no working endpoint discovered before scan ended"
	if lastErrLine != "" {
		errMsg = lastErrLine
	}
	s.emit(ScanEvent{Done: true, Error: errMsg})
	return nil, errors.New(errMsg)
}

func (s *Scanner) emit(ev ScanEvent) {
	if s.onEvent != nil {
		s.onEvent(ev)
	}
}

func findFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
