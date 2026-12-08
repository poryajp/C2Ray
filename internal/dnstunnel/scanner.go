package dnstunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"

	"c2ray/internal/model"
)

const (
	ScanModeQuick  = "quick"
	ScanModeVerify = "verify"
)

// ScanRequest configures a 1- or 2-stage DNS resolver scan.
type ScanRequest struct {
	Mode              string         `json:"mode"` // "quick" or "verify"
	Engine            string         `json:"engine,omitempty"`
	ProfileID         int64          `json:"profile_id,omitempty"`
	Profile           *model.Profile `json:"profile,omitempty"`
	ResolverProfileID *int64         `json:"resolver_profile_id,omitempty"`
	Resolvers         []string       `json:"resolvers,omitempty"`
	RawText           string         `json:"raw_text,omitempty"`
	UseKevinNet       bool           `json:"use_kevinnet,omitempty"`
	Transport         string         `json:"transport,omitempty"` // "udp", "tcp", "auto"
	Concurrency       int            `json:"concurrency,omitempty"`
	TimeoutMs         int            `json:"timeout_ms,omitempty"`
	MaxResults        int            `json:"max_results,omitempty"`
	PreFilter         bool           `json:"pre_filter,omitempty"`
	SOMark            int            `json:"-"`
}

// ScanResultItem represents one verified/tested DNS resolver.
type ScanResultItem struct {
	Resolver  string `json:"resolver"`
	Transport string `json:"transport"` // "udp" or "tcp"
	RTTMs     int    `json:"rtt_ms"`
	Verified  bool   `json:"verified"`
	Stage     string `json:"stage"` // "dns" or "tunnel"
	MTU       int    `json:"mtu,omitempty"`
	Error     string `json:"error,omitempty"`
}

// AutoTuneRecommendation suggests optimal engine settings based on scan telemetry.
type AutoTuneRecommendation struct {
	Summary              string `json:"summary"`
	SuggestedPreset      string `json:"suggested_preset"`
	SuggestedTransport   string `json:"suggested_transport"`
	SuggestedMaxInflight int    `json:"suggested_max_inflight"`
	SuggestedMaxQName    int    `json:"suggested_max_qname"`
	SuggestedFEC         bool   `json:"suggested_fec"`
	AvgRTTMs             int    `json:"avg_rtt_ms"`
	SuccessRatePct       int    `json:"success_rate_pct"`
}

// ScanEvent is broadcast over WebSocket as the DNS resolver scanner progresses.
type ScanEvent struct {
	Running   bool                    `json:"running"`
	Done      bool                    `json:"done"`
	Cancelled bool                    `json:"cancelled"`
	Mode      string                  `json:"mode"`
	Engine    string                  `json:"engine,omitempty"`
	Stage     string                  `json:"stage"`
	Tested    int                     `json:"tested"`
	Total     int                     `json:"total"`
	Valid     int                     `json:"valid"`
	Rejected  int                     `json:"rejected"`
	Current   string                  `json:"current,omitempty"`
	Item      *ScanResultItem         `json:"item,omitempty"`
	Results   []ScanResultItem        `json:"results,omitempty"`
	AutoTune  *AutoTuneRecommendation `json:"auto_tune,omitempty"`
	Error     string                  `json:"error,omitempty"`
}

// Scanner runs one cancellable DNS resolver scan at a time and streams progress via onEvent.
type Scanner struct {
	binPathFn func(engine string) string
	dnsDir    string
	tmpDir    string
	onEvent   func(ScanEvent)

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
}

// NewScanner creates a unified 2-stage DNS resolver scanner.
func NewScanner(binPathFn func(engine string) string, dnsDir, tmpDir string, onEvent func(ScanEvent)) *Scanner {
	return &Scanner{
		binPathFn: binPathFn,
		dnsDir:    dnsDir,
		tmpDir:    tmpDir,
		onEvent:   onEvent,
	}
}

// Running reports whether a scan is currently active.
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

// Scan executes a quick DNS pre-scan or full engine verification scan.
func (s *Scanner) Scan(ctx context.Context, req ScanRequest) (ScanEvent, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != ScanModeVerify {
		mode = ScanModeQuick
	}
	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	if transport != "tcp" && transport != "auto" {
		transport = "udp"
	}
	concurrency := clampInt(req.Concurrency, 1, 128)
	if req.Concurrency <= 0 {
		concurrency = 32
	}
	timeout := time.Duration(clampInt(req.TimeoutMs, 500, 15000)) * time.Millisecond
	if req.TimeoutMs <= 0 {
		timeout = 2000 * time.Millisecond
	}
	maxResults := req.MaxResults
	if maxResults <= 0 {
		maxResults = 50
	}

	candidates := make([]string, 0, len(req.Resolvers)+64)
	candidates = append(candidates, req.Resolvers...)
	if strings.TrimSpace(req.RawText) != "" {
		parsed, _, _ := ParseResolversAndCIDRs(req.RawText, 4096)
		candidates = append(candidates, parsed...)
	}
	if req.UseKevinNet {
		candidates = append(candidates, LoadKevinNetResolvers(s.dnsDir)...)
	}
	candidates = NormalizeResolverList(candidates)
	if len(candidates) == 0 {
		candidates = DefaultSeedResolvers()
	}

	engine := NormalizeEngine(req.Engine)
	if req.Profile != nil && req.Profile.Settings.DNSTunnel != nil {
		engine = NormalizeEngine(req.Profile.Settings.DNSTunnel.Engine)
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return ScanEvent{}, errors.New("a DNS resolver scan is already running")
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

	queryDomain := "cloudflare.com"
	if req.Profile != nil && req.Profile.Settings.DNSTunnel != nil && len(req.Profile.Settings.DNSTunnel.Domains) > 0 {
		if mode == ScanModeVerify {
			queryDomain = req.Profile.Settings.DNSTunnel.Domains[0]
		}
	}

	var results []ScanResultItem
	var totalTested int
	var validCount, rejectedCount int
	var err error

	if mode == ScanModeQuick {
		results, totalTested, validCount, rejectedCount, err = s.runQuickDNSScan(
			scanCtx, candidates, queryDomain, transport, concurrency, timeout, maxResults, req.SOMark,
			func(ev ScanEvent) {
				ev.Mode = mode
				ev.Engine = engine
				s.emit(ev)
			},
		)
	} else {
		if req.Profile == nil || req.Profile.Settings.DNSTunnel == nil {
			return ScanEvent{}, errors.New("target DNS tunnel profile is required for verify scan")
		}
		verifyCandidates := candidates
		if req.PreFilter || len(candidates) > 64 {
			preResults, _, _, _, preErr := s.runQuickDNSScan(
				scanCtx, candidates, "cloudflare.com", transport, concurrency, timeout, 128, req.SOMark,
				func(ev ScanEvent) {
					ev.Mode = mode
					ev.Engine = engine
					ev.Stage = "pre-filter"
					s.emit(ev)
				},
			)
			if preErr != nil && errors.Is(preErr, context.Canceled) {
				ev := ScanEvent{Done: true, Cancelled: true, Mode: mode, Engine: engine, Stage: "cancelled"}
				s.emit(ev)
				return ev, preErr
			}
			filtered := make([]string, 0, len(preResults))
			for _, item := range preResults {
				filtered = append(filtered, item.Resolver)
			}
			if len(filtered) > 0 {
				verifyCandidates = NormalizeResolverList(filtered)
			}
		}

		results, totalTested, validCount, rejectedCount, err = s.runEngineVerifyScan(
			scanCtx, *req.Profile, engine, verifyCandidates, transport, concurrency, timeout, maxResults, req.SOMark,
		)
	}

	cancelled := errors.Is(err, context.Canceled) || errors.Is(scanCtx.Err(), context.Canceled)
	sort.Slice(results, func(i, j int) bool {
		if results[i].Verified != results[j].Verified {
			return results[i].Verified
		}
		return results[i].RTTMs < results[j].RTTMs
	})
	if len(results) > maxResults {
		results = results[:maxResults]
	}

	autoTune := ComputeAutoTune(engine, totalTested, results)
	finalEv := ScanEvent{
		Running:   false,
		Done:      true,
		Cancelled: cancelled,
		Mode:      mode,
		Engine:    engine,
		Stage:     "done",
		Tested:    totalTested,
		Total:     len(candidates),
		Valid:     validCount,
		Rejected:  rejectedCount,
		Results:   results,
		AutoTune:  &autoTune,
	}
	if err != nil && !cancelled {
		finalEv.Error = err.Error()
	}
	s.emit(finalEv)
	return finalEv, err
}

func (s *Scanner) runQuickDNSScan(
	ctx context.Context,
	candidates []string,
	domain string,
	transport string,
	concurrency int,
	timeout time.Duration,
	maxResults int,
	soMark int,
	emitFn func(ScanEvent),
) ([]ScanResultItem, int, int, int, error) {
	total := len(candidates)
	if total == 0 {
		return nil, 0, 0, 0, nil
	}

	jobs := make(chan string, total)
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	var mu sync.Mutex
	var results []ScanResultItem
	var tested, valid, rejected atomic.Int32
	stopEarlyCtx, stopEarlyCancel := context.WithCancel(ctx)
	defer stopEarlyCancel()

	var wg sync.WaitGroup
	workers := concurrency
	if workers > total {
		workers = total
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for resAddr := range jobs {
				if stopEarlyCtx.Err() != nil {
					return
				}
				item, ok := probeDNSResolver(stopEarlyCtx, resAddr, domain, transport, timeout, soMark)
				t := int(tested.Add(1))
				if ok {
					v := int(valid.Add(1))
					mu.Lock()
					results = append(results, item)
					if maxResults > 0 && len(results) >= maxResults {
						stopEarlyCancel()
					}
					mu.Unlock()
					if emitFn != nil {
						emitFn(ScanEvent{
							Running:  true,
							Stage:    "dns",
							Tested:   t,
							Total:    total,
							Valid:    v,
							Rejected: int(rejected.Load()),
							Current:  resAddr,
							Item:     &item,
						})
					}
				} else {
					r := int(rejected.Add(1))
					if emitFn != nil && (t%10 == 0 || t == total) {
						emitFn(ScanEvent{
							Running:  true,
							Stage:    "dns",
							Tested:   t,
							Total:    total,
							Valid:    int(valid.Load()),
							Rejected: r,
							Current:  resAddr,
						})
					}
				}
			}
		}()
	}
	wg.Wait()

	return results, int(tested.Load()), int(valid.Load()), int(rejected.Load()), ctx.Err()
}

func (s *Scanner) runEngineVerifyScan(
	ctx context.Context,
	prof model.Profile,
	engine string,
	candidates []string,
	transport string,
	concurrency int,
	timeout time.Duration,
	maxResults int,
	soMark int,
) ([]ScanResultItem, int, int, int, error) {
	switch engine {
	case EngineCottenDNS:
		return s.runCottenVerifyScan(ctx, prof, candidates, maxResults)
	case EngineSoar:
		return s.runSoarVerifyScan(ctx, prof, candidates, transport, maxResults, soMark)
	default:
		// MasterDNS / StormDNS: test against the profile's delegated tunnel domain
		domain := "cloudflare.com"
		if prof.Settings.DNSTunnel != nil && len(prof.Settings.DNSTunnel.Domains) > 0 {
			domain = prof.Settings.DNSTunnel.Domains[0]
		}
		results, tested, valid, rejected, err := s.runQuickDNSScan(
			ctx, candidates, domain, transport, concurrency, timeout, maxResults, soMark,
			func(ev ScanEvent) {
				ev.Mode = ScanModeVerify
				ev.Engine = engine
				ev.Stage = "tunnel"
				s.emit(ev)
			},
		)
		for i := range results {
			results[i].Stage = "tunnel"
			results[i].Verified = true
		}
		return results, tested, valid, rejected, err
	}
}

func (s *Scanner) runCottenVerifyScan(ctx context.Context, prof model.Profile, candidates []string, maxResults int) ([]ScanResultItem, int, int, int, error) {
	binPath := ""
	if s.binPathFn != nil {
		binPath = s.binPathFn(EngineCottenDNS)
	}
	if binPath == "" {
		return nil, 0, 0, 0, errors.New("cottendns binary is not installed")
	}
	if _, err := os.Stat(binPath); err != nil {
		return nil, 0, 0, 0, errors.New("cottendns binary is not installed; install it in Core tab first")
	}

	scanDir := filepath.Join(s.tmpDir, fmt.Sprintf("cottenscan-%d", time.Now().UnixNano()))
	if abs, err := filepath.Abs(scanDir); err == nil {
		scanDir = abs
	}
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		return nil, 0, 0, 0, err
	}
	defer os.RemoveAll(scanDir)

	profCopy := prof
	dtCopy := *prof.Settings.DNSTunnel
	dtCopy.Resolvers = candidates
	profCopy.Settings.DNSTunnel = &dtCopy

	rendered, err := RenderConfig(profCopy, DefaultListenPort+11, scanDir, "info")
	if err != nil {
		return nil, 0, 0, 0, err
	}
	cfgPath := filepath.Join(scanDir, "client_config.toml")
	resPath := filepath.Join(scanDir, "client_resolvers.txt")
	if err := os.WriteFile(cfgPath, []byte(rendered.Config), 0o600); err != nil {
		return nil, 0, 0, 0, err
	}
	if err := os.WriteFile(resPath, []byte(rendered.Resolvers), 0o600); err != nil {
		return nil, 0, 0, 0, err
	}

	cmd := exec.CommandContext(ctx, binPath, "-config", cfgPath, "-resolvers", resPath, "-scan-only")
	cmd.Dir = scanDir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, 0, 0, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, 0, 0, 0, err
	}

	var results []ScanResultItem
	total := len(candidates)
	var tested, valid, rejected int

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(sc.Text(), ""))
		evType, fields := ParseWDScanLine(line)
		switch evType {
		case "started":
			if n := parseIntField(fields["total"]); n > 0 {
				total = n
			}
		case "testing":
			s.emit(ScanEvent{
				Running:  true,
				Mode:     ScanModeVerify,
				Engine:   EngineCottenDNS,
				Stage:    "tunnel",
				Tested:   tested,
				Total:    total,
				Valid:    valid,
				Rejected: rejected,
				Current:  fields["resolver"],
			})
		case "valid":
			tested++
			valid++
			tr := fields["transport"]
			if tr == "" {
				tr = "udp"
			}
			item := ScanResultItem{
				Resolver:  fields["resolver"],
				Transport: tr,
				Verified:  true,
				Stage:     "tunnel",
			}
			results = append(results, item)
			s.emit(ScanEvent{
				Running:  true,
				Mode:     ScanModeVerify,
				Engine:   EngineCottenDNS,
				Stage:    "tunnel",
				Tested:   tested,
				Total:    total,
				Valid:    valid,
				Rejected: rejected,
				Current:  item.Resolver,
				Item:     &item,
			})
			if maxResults > 0 && len(results) >= maxResults {
				_ = cmd.Process.Kill()
			}
		case "rejected":
			tested++
			rejected++
		case "complete":
			if n := parseIntField(fields["valid"]); n > valid {
				valid = n
			}
			if n := parseIntField(fields["rejected"]); n > rejected {
				rejected = n
			}
		}
	}
	_ = cmd.Wait()
	return results, tested, valid, rejected, ctx.Err()
}

func (s *Scanner) runSoarVerifyScan(ctx context.Context, prof model.Profile, candidates []string, transport string, maxResults int, soMark int) ([]ScanResultItem, int, int, int, error) {
	dt := prof.Settings.DNSTunnel
	if dt == nil || len(dt.Domains) == 0 {
		return nil, 0, 0, 0, errors.New("soar domain is required")
	}
	pubKey, err := parseSoarPublicKey(dt.EncryptionKey)
	if err != nil {
		return nil, 0, 0, 0, err
	}

	batch := candidates
	if len(batch) > 32 {
		batch = batch[:32]
	}

	sc := buildNormalizedSoarConfig(dt)
	if transport == "tcp" {
		sc.Transport = "only"
	} else if transport == "auto" {
		sc.Transport = "auto"
	}

	soarCfg := soar.Config{
		Zone:          dt.Domains[0],
		ServerKey:     pubKey,
		Resolvers:     batch,
		SafeQName:     sc.SafeQName,
		MaxQName:      sc.MaxQName,
		Hold:          time.Duration(sc.HoldMs) * time.Millisecond,
		MaxInflight:   clampInt(sc.MaxInflight, 8, 256),
		MaxPathWindow: sc.MaxPathWindow,
		MaxAnswer:     sc.MaxAnswer,
		TCP:           sc.Transport,
		Discovery:     soar.Discovery{Enabled: false},
	}
	if ctrl := socketControlWithMark(soMark); ctrl != nil {
		soarCfg.ListenPacket = func(lCtx context.Context, network, address string) (net.PacketConn, error) {
			lc := net.ListenConfig{Control: ctrl}
			return lc.ListenPacket(lCtx, network, address)
		}
		soarCfg.DialTCP = func(dCtx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 8 * time.Second, Control: ctrl}
			return d.DialContext(dCtx, network, address)
		}
	}

	client, err := soar.NewClient(soarCfg)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	defer client.Close()

	// Trigger session handshake and probe HTTPS through the tunnel
	probeCtx, probeCancel := context.WithTimeout(ctx, 20*time.Second)
	defer probeCancel()

	tr := &http.Transport{
		DialContext:         client.DialContext,
		TLSHandshakeTimeout: 12 * time.Second,
	}
	httpClient := &http.Client{Timeout: 15 * time.Second, Transport: tr}
	req, _ := http.NewRequestWithContext(probeCtx, http.MethodGet, "https://www.gstatic.com/generate_204", nil)
	if resp, err := httpClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}

	stats := client.PathStats()
	var results []ScanResultItem
	valid, rejected := 0, 0
	for _, ps := range stats {
		if ps.Verified && !ps.Suspended {
			valid++
			item := ScanResultItem{
				Resolver:  ps.Resolver,
				Transport: ps.Transport,
				RTTMs:     int(ps.RTT.Milliseconds()),
				Verified:  true,
				Stage:     "tunnel",
				MTU:       ps.NameLen,
			}
			results = append(results, item)
			s.emit(ScanEvent{
				Running:  true,
				Mode:     ScanModeVerify,
				Engine:   EngineSoar,
				Stage:    "tunnel",
				Tested:   len(batch),
				Total:    len(batch),
				Valid:    valid,
				Rejected: rejected,
				Current:  ps.Resolver,
				Item:     &item,
			})
			if maxResults > 0 && len(results) >= maxResults {
				break
			}
		} else {
			rejected++
		}
	}
	return results, len(batch), valid, rejected, ctx.Err()
}

var wdKeyValRe = regexp.MustCompile(`(\w+)=([^\s]+)`)

// ParseWDScanLine parses a `WD_SCAN event=...` telemetry line emitted by CottenDNS `-scan-only`.
func ParseWDScanLine(line string) (string, map[string]string) {
	idx := strings.Index(line, "WD_SCAN ")
	if idx < 0 {
		return "", nil
	}
	rest := line[idx+len("WD_SCAN "):]
	fields := make(map[string]string)
	for _, m := range wdKeyValRe.FindAllStringSubmatch(rest, -1) {
		if len(m) == 3 {
			fields[m[1]] = m[2]
		}
	}
	return fields["event"], fields
}

func parseIntField(s string) int {
	var n int
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}

// ComputeAutoTune derives recommended DNS tunnel settings from scan results.
func ComputeAutoTune(engine string, totalTested int, results []ScanResultItem) AutoTuneRecommendation {
	rec := AutoTuneRecommendation{
		SuggestedPreset:      "default",
		SuggestedTransport:   "auto",
		SuggestedMaxInflight: 128,
		SuggestedMaxQName:    253,
	}
	if totalTested > 0 {
		rec.SuccessRatePct = (len(results) * 100) / totalTested
	}
	if len(results) == 0 {
		rec.Summary = "No working resolvers found; try TCP fallback or conservative QNAME/MTU limits."
		if engine == EngineSoar {
			rec.SuggestedPreset = "conservative"
			rec.SuggestedTransport = "only"
			rec.SuggestedMaxInflight = 32
			rec.SuggestedMaxQName = 101
		} else {
			rec.SuggestedPreset = "tcp-survival"
			rec.SuggestedTransport = "tcp"
			rec.SuggestedMaxInflight = 64
			rec.SuggestedFEC = true
		}
		return rec
	}

	var sumRTT, tcpCount, udpCount int
	for _, r := range results {
		sumRTT += r.RTTMs
		if r.Transport == "tcp" {
			tcpCount++
		} else {
			udpCount++
		}
	}
	avgRTT := sumRTT / len(results)
	rec.AvgRTTMs = avgRTT

	if tcpCount > udpCount && udpCount == 0 {
		rec.SuggestedTransport = "tcp"
		if engine == EngineSoar {
			rec.SuggestedTransport = "only"
			rec.SuggestedPreset = "conservative"
			rec.SuggestedMaxQName = 101
			rec.SuggestedMaxInflight = 32
		} else {
			rec.SuggestedPreset = "tcp-survival"
			rec.SuggestedMaxInflight = 64
		}
		rec.Summary = fmt.Sprintf("UDP blocked or unreachable; TCP/53 works (avg %dms). Recommended TCP survival mode.", avgRTT)
		return rec
	}

	if avgRTT > 320 || (totalTested >= 10 && rec.SuccessRatePct < 20) {
		if engine == EngineSoar {
			rec.SuggestedPreset = "conservative"
			rec.SuggestedMaxQName = 101
			rec.SuggestedMaxInflight = 32
		} else {
			rec.SuggestedPreset = "survival"
			rec.SuggestedMaxInflight = 128
			rec.SuggestedFEC = true
		}
		rec.Summary = fmt.Sprintf("High latency or restrictive network (avg %dms, %d%% pass). Recommended survival/FEC tuning.", avgRTT, rec.SuccessRatePct)
		return rec
	}

	if engine == EngineSoar {
		rec.SuggestedPreset = "fast"
		rec.SuggestedMaxInflight = 256
	} else {
		rec.SuggestedPreset = "speed"
		rec.SuggestedMaxInflight = 256
	}
	rec.Summary = fmt.Sprintf("Healthy DNS paths (avg %dms, %d valid). Recommended speed tuning.", avgRTT, len(results))
	return rec
}

func probeDNSResolver(ctx context.Context, addr, domain, transport string, timeout time.Duration, soMark int) (ScanResultItem, bool) {
	if transport == "tcp" {
		rtt, err := queryDNSOverTCP(ctx, addr, domain, timeout, soMark)
		if err == nil {
			return ScanResultItem{Resolver: addr, Transport: "tcp", RTTMs: rtt, Stage: "dns"}, true
		}
		return ScanResultItem{Resolver: addr, Transport: "tcp", Error: err.Error()}, false
	}

	rtt, err := queryDNSOverUDP(ctx, addr, domain, timeout, soMark)
	if err == nil {
		return ScanResultItem{Resolver: addr, Transport: "udp", RTTMs: rtt, Stage: "dns"}, true
	}
	if transport == "auto" {
		tcpRTT, tcpErr := queryDNSOverTCP(ctx, addr, domain, timeout, soMark)
		if tcpErr == nil {
			return ScanResultItem{Resolver: addr, Transport: "tcp", RTTMs: tcpRTT, Stage: "dns"}, true
		}
	}
	return ScanResultItem{Resolver: addr, Transport: "udp", Error: err.Error()}, false
}

func queryDNSOverUDP(ctx context.Context, addr, domain string, timeout time.Duration, soMark int) (int, error) {
	txID, pkt := buildDNSQueryPacket(domain)
	d := net.Dialer{Timeout: timeout, Control: socketControlWithMark(soMark)}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	if err := validateDNSResponse(buf[:n], txID); err != nil {
		return 0, err
	}
	return int(time.Since(start).Milliseconds()), nil
}

func queryDNSOverTCP(ctx context.Context, addr, domain string, timeout time.Duration, soMark int) (int, error) {
	txID, pkt := buildDNSQueryPacket(domain)
	d := net.Dialer{Timeout: timeout, Control: socketControlWithMark(soMark)}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
	copy(framed[2:], pkt)

	start := time.Now()
	if _, err := conn.Write(framed); err != nil {
		return 0, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 4096 {
		return 0, fmt.Errorf("invalid TCP DNS response length %d", respLen)
	}
	buf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, err
	}
	if err := validateDNSResponse(buf, txID); err != nil {
		return 0, err
	}
	return int(time.Since(start).Milliseconds()), nil
}

func buildDNSQueryPacket(domain string) (uint16, []byte) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	// 12-byte DNS header: ID, Flags=0x0100 (RD=1), QDCOUNT=1
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)

	for _, label := range strings.Split(strings.TrimSuffix(strings.TrimSpace(domain), "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)                   // root label
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN
	return txID, pkt
}

func validateDNSResponse(resp []byte, expectedTxID uint16) error {
	if len(resp) < 12 {
		return fmt.Errorf("short DNS packet (%d bytes)", len(resp))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedTxID {
		return fmt.Errorf("mismatched DNS transaction ID")
	}
	if resp[2]&0x80 == 0 {
		return fmt.Errorf("packet is not a DNS response")
	}
	return nil
}

func (s *Scanner) emit(ev ScanEvent) {
	if s.onEvent != nil {
		s.onEvent(ev)
	}
}
