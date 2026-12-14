package snispoof

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2ray/internal/tun"
)

// DefaultTargets mirrors mirarr-app/network-checker's SNI Spoof Check default target list.
var DefaultTargets = []string{
	"hcaptcha.com",
	"www.sciencedirect.com",
	"auth.vercel.com",
	"chess.com",
	"unpkg.com",
	"static.cloudflareinsights.com",
	"www.speedtest.net",
}

// DefaultPorts is the default quick-scan HTTPS port list.
var DefaultPorts = []int{443}

// AllPorts is the comprehensive Cloudflare HTTPS port list from network-checker.
var AllPorts = []int{443, 2053, 2083, 2087, 2096, 8443}

// DefaultPublicIPURL is used to detect the user's real public IP for /cdn-cgi/trace matching.
const DefaultPublicIPURL = "http://chabokan.net/ip/"

// ErrScanAlreadyRunning is returned when a scan is requested while another is active.
var ErrScanAlreadyRunning = errors.New("an SNI spoof scan is already running")

// ScanRequest configures an SNI Spoof Check run.
type ScanRequest struct {
	Targets       []string `json:"targets,omitempty"`
	RawTargets    string   `json:"raw_targets,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	TimeoutSec    int      `json:"timeout_sec,omitempty"`
	Retries       int      `json:"retries,omitempty"`
	Concurrency   int      `json:"concurrency,omitempty"`
	EnableIPCheck *bool    `json:"enable_ip_check,omitempty"`
	ManualIP      string   `json:"manual_ip,omitempty"`
}

// ScanOptions provides runtime bypass configuration and optional test hooks.
type ScanOptions struct {
	Bypass      tun.BypassInfo
	DirectDNS   []string
	PublicIPURL string
	ResolveIPv4 func(ctx context.Context, host string) ([]string, error)
	DialTCP     func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, time.Duration, error)
}

// PortResult records connectivity and TCP RTT for a single port on a resolved IP.
type PortResult struct {
	Port      int   `json:"port"`
	Open      bool  `json:"open"`
	LatencyMS int64 `json:"latency_ms,omitempty"`
}

// IPCheckResult records whether /cdn-cgi/trace returned the user's real public IP.
type IPCheckResult struct {
	Matched    bool   `json:"matched"`
	DetectedIP string `json:"detected_ip,omitempty"`
}

// TargetResult holds the scan outcome for a single target+IP pair.
type TargetResult struct {
	Target      string         `json:"target"`
	IP          string         `json:"ip"`
	Status      string         `json:"status"` // "ok", "fail", "filtered", "error"
	LatencyMS   int64          `json:"latency_ms,omitempty"`
	TCPMS       int64          `json:"tcp_ms,omitempty"`
	TLSMS       int64          `json:"tls_ms,omitempty"`
	PortResults []PortResult   `json:"port_results,omitempty"`
	IPCheck     *IPCheckResult `json:"ip_check,omitempty"`
	Error       string         `json:"error,omitempty"`
}

// ScanEvent is broadcast over WebSocket and returned at the end of a scan.
type ScanEvent struct {
	Running          bool           `json:"running"`
	Done             bool           `json:"done"`
	Cancelled        bool           `json:"cancelled"`
	Stage            string         `json:"stage"`
	UserPublicIP     string         `json:"user_public_ip,omitempty"`
	CompletedTargets int            `json:"completed_targets"`
	TotalTargets     int            `json:"total_targets"`
	SpoofLikelyOpen  bool           `json:"spoof_likely_open"`
	Latest           *TargetResult  `json:"latest,omitempty"`
	Results          []TargetResult `json:"results,omitempty"`
	Error            string         `json:"error,omitempty"`
}

// Scanner executes one cancellable SNI Spoof Check at a time.
type Scanner struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	onEvent func(ScanEvent)
}

// NewScanner creates a Scanner that forwards progress events to onEvent.
func NewScanner(onEvent func(ScanEvent)) *Scanner {
	return &Scanner{onEvent: onEvent}
}

// Running reports whether a scan is currently in progress.
func (s *Scanner) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Cancel stops an active scan if one is running.
func (s *Scanner) Cancel() bool {
	s.mu.Lock()
	cancel := s.cancel
	running := s.running
	s.mu.Unlock()
	if running && cancel != nil {
		cancel()
		return true
	}
	return false
}

func (s *Scanner) emit(ev ScanEvent) {
	if s.onEvent != nil {
		s.onEvent(ev)
	}
}

// ParseTargets normalizes targets from a slice and/or newline/comma-separated text.
// Comments (#) and URL schemes/paths are stripped, and DefaultTargets is returned when empty.
func ParseTargets(list []string, raw string) []string {
	seen := make(map[string]bool)
	var out []string

	add := func(item string) {
		t := strings.TrimSpace(item)
		if t == "" || strings.HasPrefix(t, "#") {
			return
		}
		if strings.Contains(t, "://") {
			if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
				t = u.Hostname()
			}
		} else if idx := strings.IndexAny(t, "/?"); idx > 0 {
			t = t[:idx]
		}
		t = strings.TrimSpace(strings.TrimSuffix(t, "."))
		if t == "" {
			return
		}
		key := strings.ToLower(t)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, t)
	}

	for _, item := range list {
		add(item)
	}
	if strings.TrimSpace(raw) != "" {
		normalized := strings.ReplaceAll(raw, "\r\n", "\n")
		for _, line := range strings.Split(normalized, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, part := range strings.Split(line, ",") {
				add(part)
			}
		}
	}

	if len(out) == 0 {
		out = append(out, DefaultTargets...)
	}
	return out
}

func normalizePorts(ports []int) []int {
	seen := make(map[int]bool)
	var out []int
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return append([]int(nil), DefaultPorts...)
	}
	return out
}

func isIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

var (
	jsonIPRe  = regexp.MustCompile(`"ip"\s*:\s*"([^"]+)"`)
	traceIPRe = regexp.MustCompile(`(?m)^ip=(.+)$`)
)

// DetectPublicIP fetches the user's public IP from publicIPURL (defaulting to DefaultPublicIPURL).
func DetectPublicIP(ctx context.Context, publicIPURL string, opts ScanOptions) string {
	endpoint := strings.TrimSpace(publicIPURL)
	if endpoint == "" {
		endpoint = DefaultPublicIPURL
	}

	transport := &http.Transport{
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			if opts.DialTCP != nil {
				c, _, err := opts.DialTCP(dCtx, addr, 6*time.Second)
				return c, err
			}
			if opts.Bypass.Active {
				c, _, err := tun.DialBypassTCP(dCtx, addr, 6*time.Second, opts.Bypass, opts.DirectDNS)
				return c, err
			}
			return (&net.Dialer{Timeout: 6 * time.Second}).DialContext(dCtx, network, addr)
		},
	}
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: transport,
	}

	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return ""
		}
		reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			return ""
		}
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			if readErr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				text := strings.TrimSpace(string(body))
				if m := jsonIPRe.FindStringSubmatch(text); len(m) == 2 {
					if ip := net.ParseIP(strings.TrimSpace(m[1])); ip != nil {
						return ip.String()
					}
				}
				if ip := net.ParseIP(text); ip != nil {
					return ip.String()
				}
			}
		} else {
			cancel()
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(300 * time.Millisecond):
		}
	}
	return ""
}

func dialTCP(ctx context.Context, addr string, timeout time.Duration, opts ScanOptions) (net.Conn, time.Duration, error) {
	if opts.DialTCP != nil {
		return opts.DialTCP(ctx, addr, timeout)
	}
	if opts.Bypass.Active {
		return tun.DialBypassTCP(ctx, addr, timeout, opts.Bypass, opts.DirectDNS)
	}
	d := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	return conn, time.Since(start), err
}

func resolveIPv4(ctx context.Context, target string, opts ScanOptions) ([]string, error) {
	if isIPv4(target) {
		return []string{target}, nil
	}
	if opts.ResolveIPv4 != nil {
		return opts.ResolveIPv4(ctx, target)
	}

	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if !opts.Bypass.Active {
		ips, err := net.DefaultResolver.LookupIP(rCtx, "ip4", target)
		if err != nil {
			return nil, err
		}
		return dedupIPv4(ips), nil
	}

	dnsServers := collectDirectDNS(opts.DirectDNS)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			var lastErr error
			for _, dnsAddr := range dnsServers {
				if dCtx.Err() != nil {
					return nil, dCtx.Err()
				}
				conn, _, err := tun.DialBypassTCP(dCtx, dnsAddr, 3*time.Second, opts.Bypass, opts.DirectDNS)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no direct DNS servers available")
			}
			return nil, lastErr
		},
	}
	ips, err := resolver.LookupIP(rCtx, "ip4", target)
	if err != nil {
		return nil, err
	}
	return dedupIPv4(ips), nil
}

func dedupIPv4(ips []net.IP) []string {
	seen := make(map[string]bool)
	var out []string
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() || ip4.IsLinkLocalUnicast() {
			continue
		}
		// Skip FakeDNS 198.18.0.0/15, but keep 10.x.x.x so sinkholed IPs are reported as "filtered".
		if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
			continue
		}
		s := ip4.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func collectDirectDNS(directDNS []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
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
			out = append(out, canon)
		}
	}
	for _, s := range directDNS {
		add(s)
	}
	add("8.8.8.8:53")
	add("1.1.1.1:53")
	return out
}

func checkPort(ctx context.Context, ip string, port int, timeout time.Duration, retries int, opts ScanOptions) PortResult {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	for attempt := 0; attempt < retries; attempt++ {
		if ctx.Err() != nil {
			break
		}
		conn, rtt, err := dialTCP(ctx, addr, timeout, opts)
		if err == nil {
			_ = conn.Close()
			ms := rtt.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			return PortResult{Port: port, Open: true, LatencyMS: ms}
		}
	}
	return PortResult{Port: port, Open: false}
}

func checkIPTrace(ctx context.Context, domain, ip string, port int, timeout time.Duration, userPublicIP string, opts ScanOptions) (IPCheckResult, int64) {
	traceTimeout := timeout
	if traceTimeout < 5*time.Second {
		traceTimeout = 5 * time.Second
	}
	if traceTimeout > 10*time.Second {
		traceTimeout = 10 * time.Second
	}

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	tCtx, cancel := context.WithTimeout(ctx, traceTimeout)
	defer cancel()

	start := time.Now()
	rawConn, _, err := dialTCP(tCtx, addr, traceTimeout, opts)
	if err != nil {
		return IPCheckResult{Matched: false}, 0
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true, //nolint:gosec // SNI spoof trace accepts server cert regardless of domain
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(tCtx); err != nil {
		return IPCheckResult{Matched: false}, 0
	}
	tlsMS := time.Since(start).Milliseconds()
	if tlsMS < 1 {
		tlsMS = 1
	}

	_ = tlsConn.SetDeadline(time.Now().Add(traceTimeout))
	reqStr := fmt.Sprintf("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", domain)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return IPCheckResult{Matched: false}, tlsMS
	}

	body, err := io.ReadAll(io.LimitReader(tlsConn, 8192))
	if err != nil && len(body) == 0 {
		return IPCheckResult{Matched: false}, tlsMS
	}

	m := traceIPRe.FindSubmatch(body)
	if len(m) != 2 {
		return IPCheckResult{Matched: false}, tlsMS
	}
	detectedIP := strings.TrimSpace(string(m[1]))
	return IPCheckResult{
		Matched:    userPublicIP != "" && detectedIP == userPublicIP,
		DetectedIP: detectedIP,
	}, tlsMS
}

// SortResults orders results so IP-verified working domains with lowest latency appear first,
// followed by unverified working domains by lowest latency, then filtered/fail/error entries.
func SortResults(results []TargetResult) {
	rank := func(r TargetResult) int {
		switch r.Status {
		case "ok":
			if r.IPCheck != nil && r.IPCheck.Matched {
				return 0
			}
			return 1
		case "filtered":
			return 2
		case "fail":
			return 3
		default:
			return 4
		}
	}
	effLatency := func(r TargetResult) int64 {
		if r.LatencyMS > 0 {
			return r.LatencyMS
		}
		if r.TCPMS > 0 {
			return r.TCPMS
		}
		return math.MaxInt64
	}
	sort.SliceStable(results, func(i, j int) bool {
		ri, rj := rank(results[i]), rank(results[j])
		if ri != rj {
			return ri < rj
		}
		li, lj := effLatency(results[i]), effLatency(results[j])
		if li != lj {
			return li < lj
		}
		if results[i].TCPMS != results[j].TCPMS {
			return results[i].TCPMS < results[j].TCPMS
		}
		if results[i].Target != results[j].Target {
			return results[i].Target < results[j].Target
		}
		return results[i].IP < results[j].IP
	})
}

func computeSpoofLikelyOpen(results []TargetResult) bool {
	for _, r := range results {
		if r.Status == "ok" && r.IPCheck != nil && r.IPCheck.Matched {
			return true
		}
	}
	return false
}

// Scan executes an SNI Spoof Check across the configured targets and emits progress events.
func (s *Scanner) Scan(ctx context.Context, req ScanRequest, opts ScanOptions) (ScanEvent, error) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return ScanEvent{}, ErrScanAlreadyRunning
	}
	scanCtx, cancel := context.WithCancel(ctx)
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

	targets := ParseTargets(req.Targets, req.RawTargets)
	ports := normalizePorts(req.Ports)

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 5
	}
	if timeoutSec > 30 {
		timeoutSec = 30
	}
	timeout := time.Duration(timeoutSec) * time.Second

	retries := req.Retries
	if retries <= 0 {
		retries = 2
	}
	if retries > 5 {
		retries = 5
	}

	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 12
	}
	if concurrency > 30 {
		concurrency = 30
	}

	enableIPCheck := true
	if req.EnableIPCheck != nil {
		enableIPCheck = *req.EnableIPCheck
	}

	var userPublicIP string
	if enableIPCheck {
		s.emit(ScanEvent{
			Running:      true,
			Stage:        "detecting_ip",
			TotalTargets: len(targets),
		})
		if manual := strings.TrimSpace(req.ManualIP); manual != "" {
			userPublicIP = manual
		} else {
			userPublicIP = DetectPublicIP(scanCtx, opts.PublicIPURL, opts)
		}
	}

	s.emit(ScanEvent{
		Running:      true,
		Stage:        "scanning",
		UserPublicIP: userPublicIP,
		TotalTargets: len(targets),
	})

	jobs := make(chan string, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	var (
		resMu     sync.Mutex
		allRes    []TargetResult
		completed int
	)

	workerCount := concurrency
	if workerCount > len(targets) {
		workerCount = len(targets)
	}

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				targetResults := processTarget(scanCtx, target, ports, timeout, retries, enableIPCheck, userPublicIP, opts)

				resMu.Lock()
				completed++
				allRes = append(allRes, targetResults...)
				snapshot := append([]TargetResult(nil), allRes...)
				SortResults(snapshot)
				var latest *TargetResult
				if len(targetResults) > 0 {
					cp := targetResults[len(targetResults)-1]
					latest = &cp
				}
				ev := ScanEvent{
					Running:          true,
					Stage:            "scanning",
					UserPublicIP:     userPublicIP,
					CompletedTargets: completed,
					TotalTargets:     len(targets),
					SpoofLikelyOpen:  computeSpoofLikelyOpen(snapshot),
					Latest:           latest,
					Results:          snapshot,
				}
				resMu.Unlock()

				s.emit(ev)
			}
		}()
	}
	wg.Wait()

	SortResults(allRes)
	cancelled := scanCtx.Err() != nil
	finalEv := ScanEvent{
		Running:          false,
		Done:             !cancelled,
		Cancelled:        cancelled,
		Stage:            "done",
		UserPublicIP:     userPublicIP,
		CompletedTargets: completed,
		TotalTargets:     len(targets),
		SpoofLikelyOpen:  computeSpoofLikelyOpen(allRes),
		Results:          allRes,
	}
	if cancelled {
		finalEv.Stage = "cancelled"
	}
	s.emit(finalEv)
	return finalEv, nil
}

func processTarget(
	ctx context.Context,
	target string,
	ports []int,
	timeout time.Duration,
	retries int,
	enableIPCheck bool,
	userPublicIP string,
	opts ScanOptions,
) []TargetResult {
	ips, err := resolveIPv4(ctx, target, opts)
	if err != nil || len(ips) == 0 {
		msg := "Could not resolve"
		if err != nil {
			msg = err.Error()
		}
		return []TargetResult{{
			Target: target,
			Status: "error",
			Error:  msg,
		}}
	}

	var out []TargetResult
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		if strings.HasPrefix(ip, "10.") {
			out = append(out, TargetResult{
				Target: target,
				IP:     ip,
				Status: "filtered",
				Error:  "Blocked/Internal IP",
			})
			continue
		}

		portResults := make([]PortResult, 0, len(ports))
		var minTCP int64
		var tlsPort int
		for _, port := range ports {
			if ctx.Err() != nil {
				break
			}
			pr := checkPort(ctx, ip, port, timeout, retries, opts)
			portResults = append(portResults, pr)
			if pr.Open {
				if minTCP == 0 || pr.LatencyMS < minTCP {
					minTCP = pr.LatencyMS
				}
				if tlsPort == 0 || port == 443 {
					tlsPort = port
				}
			}
		}

		if tlsPort == 0 {
			out = append(out, TargetResult{
				Target:      target,
				IP:          ip,
				Status:      "fail",
				PortResults: portResults,
			})
			continue
		}

		var ipCheck *IPCheckResult
		var tlsMS int64
		if enableIPCheck && !isIPv4(target) {
			res, measuredTLS := checkIPTrace(ctx, target, ip, tlsPort, timeout, userPublicIP, opts)
			ipCheck = &res
			tlsMS = measuredTLS
		}

		effLatency := minTCP
		if tlsMS > 0 {
			effLatency = tlsMS
		}
		out = append(out, TargetResult{
			Target:      target,
			IP:          ip,
			Status:      "ok",
			LatencyMS:   effLatency,
			TCPMS:       minTCP,
			TLSMS:       tlsMS,
			PortResults: portResults,
			IPCheck:     ipCheck,
		})
	}
	return out
}

// Unused import guard for encoding/binary if needed by future extensions.
var _ = binary.BigEndian
