package spoof

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

// ProbeOptions configures RunProbeMatrix or Calibrate.
type ProbeOptions struct {
	TargetIP   string
	TargetPort uint16
	TargetSNI  string
	DecoySNI   string
	Suite      string
	Repeat     int
	Timeout    time.Duration
	EngineOpts EngineOptions
}

// ProbeResult captures the outcome and wire-level diagnostics of testing a single drop strategy.
type ProbeResult struct {
	Strategy        string
	Spec            packet.DropSpec
	HandshakeOK     bool
	HostnameOK      bool
	PeerCN          string
	OutPackets      int
	DataACKSeen     bool
	ServerHelloSeen bool
	ServerHelloTTL  uint8
	SIDMatch        string
	SNIPos          string
	TLSAlertSeen    bool
	DPIReset        bool
	RSTTTL          uint8
	SYNACKTTL       uint8
	ICMPInfo        string
	LatencyMs       int64
	Err             string
}

// CandidateSpecs returns the ordered list of DropSpecs to test for a given auto/probe mode.
func CandidateSpecs(mode string, ttlMin, ttlMax int) ([]packet.DropSpec, error) {
	ipoptOrder := []string{
		"ipopt-rr",
		"ipopt-rr39",
		"ipopt-sec",
		"ipopt-ra",
		"ipopt-ts",
		"ipopt-ts36",
		"ipopt-lsrr",
		"ipopt-nop",
		"ipopt-nop40",
		"ipopt-exp",
		"ipopt-ssrr",
	}

	d222Order := []string{
		"ipopt-rr+d222@140ms",
		"ttl:9+d222@140ms",
		"md5sig+d222@140ms",
		"ttl:10+d222@140ms",
		"ttl:8+d222@140ms",
		"ipopt-rr+d222+rto",
		"ttl:8+d222+rto",
		"ttl:9+d222+rto",
		"ttl:10+d222+rto",
		"md5sig+d222+rto",
		"badsum+d222+rto",
	}

	rtoAndDelayOrder := []string{
		"ttl:8+rto",
		"ttl:9+rto",
		"ttl:7+rto",
		"ttl:8+rto+hex",
		"ipopt-rr+rto",
		"ipopt-rr39+rto",
		"ipopt-ts36+rto",
		"ipopt-sec+rto",
		"ipopt-ra+rto",
		"ipopt-nop40+rto",
		"badsum+rto",
		"md5sig+rto",
		"ttl:8@50ms",
		"ttl:8@150ms",
		"ipopt-rr@50ms",
		"ipopt-rr39@50ms",
		"md5sig@50ms",
	}

	hybridOrder := []string{
		"ipopt-rr+frag",
		"ipopt-sec+frag",
		"ttl:8+frag",
		"ttl:9+frag",
		"badsum+frag",
	}

	buildTTLOrder := func(lo, hi int) []packet.DropSpec {
		var raw []int
		for d := 0; d <= hi-lo; d++ {
			v1 := 8 + d
			v2 := 8 - d - 1
			if v1 >= lo && v1 <= hi {
				raw = append(raw, v1)
			}
			if v2 >= lo && v2 <= hi {
				raw = append(raw, v2)
			}
		}
		seen := make(map[int]struct{})
		var specs []packet.DropSpec
		for _, v := range raw {
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			sp, _ := packet.ParseDropMode("ttl", v)
			specs = append(specs, sp)
		}
		return specs
	}

	switch mode {
	case "auto-ipopt":
		out := make([]packet.DropSpec, 0, len(ipoptOrder)+4)
		for _, m := range ipoptOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		for _, m := range []string{"ipopt-rr+d222@140ms", "ipopt-rr+d222+rto", "ipopt-rr+rto", "ipopt-rr39+rto", "ipopt-ts36+rto", "ipopt-sec+rto"} {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		return out, nil
	case "auto-ttl":
		return buildTTLOrder(ttlMin, ttlMax), nil
	case "auto-hybrid":
		out := make([]packet.DropSpec, 0, len(hybridOrder))
		for _, m := range hybridOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		return out, nil
	case "auto":
		var out []packet.DropSpec
		for _, m := range d222Order {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		for _, m := range rtoAndDelayOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		for _, m := range ipoptOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		out = append(out, buildTTLOrder(ttlMin, ttlMax)...)
		bad, _ := packet.ParseDropMode("badsum", 0)
		out = append(out, bad)
		for _, m := range hybridOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		return out, nil
	case "all":
		var out []packet.DropSpec
		out = append(out, packet.DropSpec{Kind: packet.DropNone, Name: "direct"})
		for _, m := range rtoAndDelayOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		for _, m := range ipoptOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		out = append(out, buildTTLOrder(ttlMin, ttlMax)...)
		bad, _ := packet.ParseDropMode("badsum", 0)
		out = append(out, bad)
		for _, m := range hybridOrder {
			sp, _ := packet.ParseDropMode(m, 0)
			out = append(out, sp)
		}
		return out, nil
	default:
		sp, err := packet.ParseDropMode(mode, ttlMin)
		if err != nil {
			return nil, err
		}
		return []packet.DropSpec{sp}, nil
	}
}

// Calibrate probes candidates for "auto", "auto-ipopt", "auto-ttl", or "auto-hybrid"
// and returns the first confirmed working DropSpec.
func Calibrate(
	ctx context.Context,
	cfg config.SpoofConfig,
	targetIP string,
	targetPort uint16,
	targetSNI string,
	engOpts EngineOptions,
	logger *slog.Logger,
) (packet.DropSpec, []ProbeResult, error) {
	cands, err := CandidateSpecs(cfg.DropMode, cfg.TTLMin, cfg.TTLMax)
	if err != nil {
		return packet.DropSpec{}, nil, err
	}

	gen := &decoy.Generator{
		PayloadMode:      cfg.PayloadMode,
		HexPayload:       cfg.HexPayload,
		SNIPool:          cfg.SNIPool,
		RandomizePadding: cfg.RandomizePadding,
		MaxExtraPad:      cfg.MaxExtraPad,
	}

	opts := ProbeOptions{
		TargetIP:   targetIP,
		TargetPort: targetPort,
		TargetSNI:  targetSNI,
		Timeout:    3500 * time.Millisecond,
		EngineOpts: engOpts,
	}

	results, winner, err := runCandidates(ctx, cfg, gen, cands, opts, true, logger)
	if err != nil {
		return packet.DropSpec{}, results, err
	}
	if winner == nil {
		return packet.DropSpec{}, results, fmt.Errorf("auto-calibration (%s) found no working drop mode against %s:%d (SNI=%s)", cfg.DropMode, targetIP, targetPort, targetSNI)
	}
	return *winner, results, nil
}

// BuildDiagnosticMatrix constructs the ordered diagnostic controls + Decoy222 strategy matrix
// used by `sni-spoof probe` to test exact Decoy222 wire behavior on Windows.
func BuildDiagnosticMatrix(decoySNI string) []packet.DropSpec {
	var out []packet.DropSpec

	// 1. Baselines
	out = append(out,
		packet.DropSpec{Kind: packet.DropNone, OverrideTargetSNI: decoySNI, Name: "ctrl-direct"},
		packet.DropSpec{Kind: packet.DropNone, Name: "direct"},
	)

	// 2. Non-d222 TTL=10+rto baseline + exact Decoy222 (+d222+rto) + fast WinDivert Decoy222 (+d222@ms)
	modes := []string{
		"ttl:10+rto",
		"ttl:7+d222+rto",
		"ttl:8+d222+rto",
		"ttl:9+d222+rto",
		"ttl:10+d222+rto",
		"ttl:11+d222+rto",
		"ttl:9+d222+rto+hex",
		"ttl:10+d222+rto+hex",
		"ipopt-nop+d222+rto",
		"ipopt-rr+d222+rto",
		"ipopt-ts+d222+rto",
		"md5sig+d222+rto",
		"badsum+d222+rto",
		"ttl:8+d222@140ms",
		"ttl:9+d222@140ms",
		"ttl:10+d222@140ms",
		"ttl:9+d222@50ms",
		"ttl:10+d222@50ms",
		"ipopt-nop+d222@140ms",
		"ipopt-rr+d222@140ms",
		"md5sig+d222@140ms",
		"badsum+d222@140ms",
	}
	for _, m := range modes {
		if sp, err := packet.ParseDropMode(m, 0); err == nil {
			out = append(out, sp)
		}
	}
	return out
}

// BuildIPOptD222Matrix constructs the Priority-1 matrix covering remaining IPv4 options with +d222.
func BuildIPOptD222Matrix(decoySNI string) []packet.DropSpec {
	out := []packet.DropSpec{
		{Kind: packet.DropNone, OverrideTargetSNI: decoySNI, Name: "ctrl-direct"},
		{Kind: packet.DropNone, Name: "direct"},
	}
	modes := []string{
		"ipopt-ra+d222+rto",
		"ipopt-ra+d222@140ms",
		"ipopt-sec+d222+rto",
		"ipopt-sec+d222@140ms",
		"ipopt-lsrr+d222+rto",
		"ipopt-lsrr+d222@140ms",
		"ipopt-ssrr+d222+rto",
		"ipopt-ssrr+d222@140ms",
		"ipopt-exp+d222+rto",
		"ipopt-exp+d222@140ms",
		"ipopt-ts+d222@140ms",
		"ipopt-rr39+d222+rto",
		"ipopt-rr39+d222@140ms",
		"ipopt-ts36+d222+rto",
		"ipopt-ts36+d222@140ms",
	}
	for _, m := range modes {
		if sp, err := packet.ParseDropMode(m, 0); err == nil {
			out = append(out, sp)
		}
	}
	return out
}

func padHTTPToLen(prefix string, totalLen int) string {
	const suffix = "\r\n\r\n"
	if len(prefix)+len(suffix) >= totalLen {
		return prefix[:totalLen-len(suffix)] + suffix
	}
	need := totalLen - len(prefix) - len(suffix)
	if need >= 9 {
		return prefix + "\r\nX-Pad: " + strings.Repeat("a", need-9) + suffix
	}
	return prefix + strings.Repeat(" ", need) + suffix
}

func makeAlphaBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('A' + (i % 26))
	}
	return b
}

// BuildAblationMatrix constructs the Priority-1 payload ablation matrix to isolate
// DPI SNI parsing vs record split position vs drop mechanism.
func BuildAblationMatrix(targetSNI, decoySNI string) []packet.DropSpec {
	out := []packet.DropSpec{
		{Kind: packet.DropNone, OverrideTargetSNI: decoySNI, Name: "ctrl-direct"},
		{Kind: packet.DropNone, Name: "direct"},
		{Kind: packet.DropFragOnly, FragCutOverride: 180, Name: "ctrl-split180"},
		{Kind: packet.DropFragOnly, FragCutOverride: 64, Name: "ctrl-split64"},
	}

	noSNIBytes, _ := decoy.BuildNoSNIHello(180)
	noSNIHex := hex.EncodeToString(noSNIBytes)

	httpWL180 := hex.EncodeToString([]byte(padHTTPToLen(
		fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*", decoySNI),
		180,
	)))
	httpNoHost180 := hex.EncodeToString([]byte(padHTTPToLen(
		"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*",
		180,
	)))
	httpWL64 := hex.EncodeToString([]byte(padHTTPToLen(
		fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s", decoySNI),
		64,
	)))
	rand180 := hex.EncodeToString(makeAlphaBytes(180))
	rand64 := hex.EncodeToString(makeAlphaBytes(64))

	type variant struct {
		label       string
		decoySNI    string
		hexPayload  string
		forceHex    bool
	}
	variants := []variant{
		{label: "ch-wl", decoySNI: decoySNI},
		{label: "ch-blocked", decoySNI: targetSNI},
		{label: "ch-nosni180", hexPayload: noSNIHex, forceHex: true},
		{label: "http-wl180", hexPayload: httpWL180, forceHex: true},
		{label: "http-nohost180", hexPayload: httpNoHost180, forceHex: true},
		{label: "rand180", hexPayload: rand180, forceHex: true},
		{label: "rand64", hexPayload: rand64, forceHex: true},
		{label: "http-wl64", hexPayload: httpWL64, forceHex: true},
		{label: "hex-wl", decoySNI: decoySNI, forceHex: true},
	}

	bases := []struct {
		short string
		mode  string
	}{
		{short: "rr", mode: "ipopt-rr+d222@140ms"},
		{short: "t10", mode: "ttl:10+d222@140ms"},
		{short: "md5", mode: "md5sig+d222@140ms"},
	}

	for _, base := range bases {
		for _, v := range variants {
			sp, err := packet.ParseDropMode(base.mode, 0)
			if err != nil {
				continue
			}
			sp.Name = base.short + ":" + v.label
			if v.decoySNI != "" {
				sp.OverrideDecoySNI = v.decoySNI
			}
			if v.hexPayload != "" {
				sp.OverrideHexPayload = v.hexPayload
			}
			if v.forceHex {
				sp.HexDecoy = true
			}
			out = append(out, sp)
		}
	}

	rtoChecks := []variant{
		{label: "ch-blocked", decoySNI: targetSNI},
		{label: "ch-nosni180", hexPayload: noSNIHex, forceHex: true},
		{label: "rand180", hexPayload: rand180, forceHex: true},
	}
	for _, v := range rtoChecks {
		sp, err := packet.ParseDropMode("ttl:10+d222+rto", 0)
		if err != nil {
			continue
		}
		sp.Name = "t10rto:" + v.label
		if v.decoySNI != "" {
			sp.OverrideDecoySNI = v.decoySNI
		}
		if v.hexPayload != "" {
			sp.OverrideHexPayload = v.hexPayload
		}
		if v.forceHex {
			sp.HexDecoy = true
		}
		out = append(out, sp)
	}
	return out
}

// BuildSettleMatrix constructs the Priority-1 settle-timing sweep matrix across top drop mechanisms.
func BuildSettleMatrix(decoySNI string) []packet.DropSpec {
	out := []packet.DropSpec{
		{Kind: packet.DropNone, OverrideTargetSNI: decoySNI, Name: "ctrl-direct"},
		{Kind: packet.DropNone, Name: "direct"},
	}
	bases := []string{"ipopt-rr", "ipopt-ts", "md5sig", "ttl:9", "ttl:10"}
	delays := []int{0, 10, 20, 30, 50, 80, 110, 140}
	for _, b := range bases {
		for _, d := range delays {
			m := fmt.Sprintf("%s+d222@%dms", b, d)
			if sp, err := packet.ParseDropMode(m, 0); err == nil {
				out = append(out, sp)
			}
		}
	}
	return out
}

// RunProbeMatrix tests the diagnostic controls and drop strategies against opts.TargetIP.
func RunProbeMatrix(
	ctx context.Context,
	cfg config.SpoofConfig,
	opts ProbeOptions,
	logger *slog.Logger,
) ([]ProbeResult, error) {
	var cands []packet.DropSpec
	switch strings.ToLower(strings.TrimSpace(opts.Suite)) {
	case "", "default":
		cands = BuildDiagnosticMatrix(opts.DecoySNI)
	case "ipopt-d222":
		cands = BuildIPOptD222Matrix(opts.DecoySNI)
	case "ablation":
		cands = BuildAblationMatrix(opts.TargetSNI, opts.DecoySNI)
	case "settle":
		cands = BuildSettleMatrix(opts.DecoySNI)
	default:
		return nil, fmt.Errorf("unknown probe suite %q (supported: default, ipopt-d222, ablation, settle)", opts.Suite)
	}

	if opts.Repeat > 1 {
		expanded := make([]packet.DropSpec, 0, len(cands)*opts.Repeat)
		for _, sp := range cands {
			isCtrl := strings.HasPrefix(sp.Name, "ctrl-") || sp.Name == "direct"
			if isCtrl {
				expanded = append(expanded, sp)
				continue
			}
			for r := 1; r <= opts.Repeat; r++ {
				cp := sp
				cp.Name = fmt.Sprintf("%s#%d", sp.Name, r)
				expanded = append(expanded, cp)
			}
		}
		cands = expanded
	}

	gen := &decoy.Generator{
		PayloadMode:      cfg.PayloadMode,
		HexPayload:       cfg.HexPayload,
		SNIPool:          cfg.SNIPool,
		RandomizePadding: cfg.RandomizePadding,
		MaxExtraPad:      cfg.MaxExtraPad,
	}
	results, _, err := runCandidates(ctx, cfg, gen, cands, opts, false, logger)
	return results, err
}

func runCandidates(
	ctx context.Context,
	cfg config.SpoofConfig,
	gen *decoy.Generator,
	cands []packet.DropSpec,
	opts ProbeOptions,
	stopOnFirst bool,
	logger *slog.Logger,
) ([]ProbeResult, *packet.DropSpec, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 3500 * time.Millisecond
	}
	if opts.TargetPort == 0 {
		opts.TargetPort = 443
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	engine, err := NewEngine(ctx, []uint16{opts.TargetPort}, cfg, cands[0], gen, false, opts.EngineOpts, logger)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = engine.Close() }()

	obs, err := startInboundObserver(ctx, opts.TargetIP, opts.TargetPort, opts.EngineOpts)
	if err != nil {
		return nil, nil, err
	}
	defer obs.close()

	results := make([]ProbeResult, 0, len(cands))
	for _, spec := range cands {
		if ctx.Err() != nil {
			break
		}
		res := probeSingle(ctx, engine, obs, spec, opts)
		results = append(results, res)
		if stopOnFirst && res.HandshakeOK && res.HostnameOK && !res.DPIReset {
			w := spec
			return results, &w, nil
		}
	}
	return results, nil, nil
}

func classifySNIPos(rawCH []byte, cut int) string {
	info, err := decoy.ParseClientHelloSNI(rawCH)
	if err != nil {
		return "-"
	}
	hostStart := info.HostnameOffset
	hostEnd := info.HostnameOffset + info.HostnameLen
	switch {
	case cut >= hostEnd:
		return fmt.Sprintf("REC1(%d)", cut)
	case cut <= hostStart:
		return fmt.Sprintf("REC2(%d)", cut)
	default:
		return fmt.Sprintf("SPLIT(%d)", cut)
	}
}

type fragFirstWriteConn struct {
	net.Conn
	fragReal    bool
	cutOverride int
	doneCh      <-chan struct{}
	sniPos      string
	wrote       bool
}

func (f *fragFirstWriteConn) Write(b []byte) (int, error) {
	if !f.wrote {
		f.wrote = true
		if f.cutOverride > 0 && len(b) > 6 && b[0] == 0x16 && b[5] == 0x01 {
			if rec1, rec2, err := decoy.TLSRecordSplitAt(b, f.cutOverride); err == nil {
				f.sniPos = classifySNIPos(b, f.cutOverride)
				if _, werr := f.Conn.Write(rec1); werr != nil {
					return 0, werr
				}
				time.Sleep(20 * time.Millisecond)
				if _, werr := f.Conn.Write(rec2); werr != nil {
					return 0, werr
				}
				return len(b), nil
			}
		}
		if f.fragReal && len(b) > 6 && b[0] == 0x16 && b[5] == 0x01 {
			if rec1, rec2, err := decoy.FragmentClientHello2(b); err == nil {
				f.sniPos = classifySNIPos(b, len(rec1))
				if _, werr := f.Conn.Write(rec1); werr != nil {
					return 0, werr
				}
				if f.doneCh != nil {
					t := time.NewTimer(200 * time.Millisecond)
					select {
					case <-f.doneCh:
						t.Stop()
					case <-t.C:
					}
				}
				if _, werr := f.Conn.Write(rec2); werr != nil {
					return 0, werr
				}
				return len(b), nil
			}
		}
	}
	return f.Conn.Write(b)
}

type d222FirstWriteConn struct {
	net.Conn
	engine     *Engine
	localPort  uint16
	spec       packet.DropSpec
	decoySNI   string
	hexPayload string
	sniPos     string
	wrote      bool
}

func (d *d222FirstWriteConn) Write(b []byte) (int, error) {
	if !d.wrote {
		d.wrote = true
		if len(b) > 6 && b[0] == 0x16 && b[5] == 0x01 {
			rec1, decoyPayload, rec2, chosenSNI, err := decoy.BuildDecoy222Plan(b, d.decoySNI, d.hexPayload, d.spec.HexDecoy)
			if err != nil {
				return 0, err
			}
			d.sniPos = classifySNIPos(b, len(rec1))
			var tailSentCh chan struct{}
			if !d.spec.RTORetransmit {
				tailSentCh = make(chan struct{})
			}
			sp := d.spec
			decoySentCh, _ := d.engine.RegisterFlowD222(d.localPort, &sp, chosenSNI, decoyPayload, tailSentCh)

			if _, werr := d.Conn.Write(rec1); werr != nil {
				if tailSentCh != nil {
					close(tailSentCh)
				}
				return 0, werr
			}
			tDecoy := time.NewTimer(200 * time.Millisecond)
			select {
			case <-decoySentCh:
				tDecoy.Stop()
			case <-tDecoy.C:
			}

			settleMs := 140
			if d.spec.HasDelayOverride || d.spec.DelayOverrideMs > 0 {
				settleMs = d.spec.DelayOverrideMs
			}
			if settleMs > 0 {
				time.Sleep(time.Duration(settleMs) * time.Millisecond)
			}

			if _, werr := d.Conn.Write(rec2); werr != nil {
				if tailSentCh != nil {
					close(tailSentCh)
				}
				return 0, werr
			}
			if tailSentCh != nil {
				close(tailSentCh)
			}
			return len(b), nil
		}
	}
	return d.Conn.Write(b)
}

func probeSingle(
	ctx context.Context,
	engine *Engine,
	obs *inboundObserver,
	spec packet.DropSpec,
	opts ProbeOptions,
) ProbeResult {
	res := ProbeResult{
		Strategy: spec.Name,
		Spec:     spec,
	}

	targetAddr := net.JoinHostPort(opts.TargetIP, strconv.Itoa(int(opts.TargetPort)))
	dialer := net.Dialer{Timeout: opts.Timeout}
	start := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		res.LatencyMs = time.Since(start).Milliseconds()
		res.Err = err.Error()
		return res
	}
	defer rawConn.Close()

	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	setProbeSocketMark(rawConn, opts.EngineOpts.BaseSOMark|probeSpoofMarkBit)
	defer setProbeSocketMark(rawConn, opts.EngineOpts.BaseSOMark)

	var localPort uint16
	if ta, ok := rawConn.LocalAddr().(*net.TCPAddr); ok {
		localPort = uint16(ta.Port)
	}

	targetSNI := opts.TargetSNI
	if spec.OverrideTargetSNI != "" {
		targetSNI = spec.OverrideTargetSNI
	}

	timeout := opts.Timeout
	if spec.RTORetransmit && timeout < 3500*time.Millisecond {
		timeout = 3500 * time.Millisecond
	}

	var wrapped net.Conn
	var d222Conn *d222FirstWriteConn
	var fragConn *fragFirstWriteConn
	if spec.Decoy222 && localPort != 0 {
		defer engine.UnregisterFlow(localPort)
		decoySNI := opts.DecoySNI
		if spec.OverrideDecoySNI != "" {
			decoySNI = spec.OverrideDecoySNI
		}
		hexPayload := engine.cfg.HexPayload
		if spec.OverrideHexPayload != "" {
			hexPayload = spec.OverrideHexPayload
		}
		d222Conn = &d222FirstWriteConn{
			Conn:       rawConn,
			engine:     engine,
			localPort:  localPort,
			spec:       spec,
			decoySNI:   decoySNI,
			hexPayload: hexPayload,
		}
		wrapped = d222Conn
	} else {
		var doneCh <-chan struct{}
		if spec.Kind != packet.DropNone && spec.Kind != packet.DropFragOnly && localPort != 0 {
			sp := spec
			doneCh = engine.RegisterFlow(localPort, &sp, opts.DecoySNI)
			defer engine.UnregisterFlow(localPort)
		}

		fragConn = &fragFirstWriteConn{
			Conn:        rawConn,
			fragReal:    spec.FragReal,
			cutOverride: spec.FragCutOverride,
			doneCh:      doneCh,
		}
		wrapped = fragConn
	}

	tlsConn := stdtls.Client(wrapped, &stdtls.Config{
		ServerName:         targetSNI,
		MinVersion:         stdtls.VersionTLS12,
		MaxVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // Verified explicitly below via VerifyHostname(targetSNI)
	})

	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hsErr := tlsConn.HandshakeContext(hsCtx)
	res.LatencyMs = time.Since(start).Milliseconds()

	if hsErr == nil {
		res.HandshakeOK = true
		cs := tlsConn.ConnectionState()
		if len(cs.PeerCertificates) > 0 {
			res.PeerCN = cs.PeerCertificates[0].Subject.CommonName
			if cs.PeerCertificates[0].VerifyHostname(targetSNI) == nil {
				res.HostnameOK = true
			}
		}
	} else {
		res.Err = hsErr.Error()
	}

	time.Sleep(40 * time.Millisecond)
	if d222Conn != nil && d222Conn.sniPos != "" {
		res.SNIPos = d222Conn.sniPos
	} else if fragConn != nil && fragConn.sniPos != "" {
		res.SNIPos = fragConn.sniPos
	} else {
		res.SNIPos = "-"
	}
	res.OutPackets = engine.FlowOutCount(localPort)
	realSID, decoySID := engine.FlowSessionIDs(localPort)
	st := obs.snapshot(localPort)
	res.SYNACKTTL = st.synackTTL
	res.DataACKSeen = st.dataACKSeen
	res.ServerHelloSeen = st.serverHelloSeen
	res.ServerHelloTTL = st.serverHelloTTL
	res.TLSAlertSeen = st.tlsAlertSeen
	res.DPIReset = st.rstSeen
	res.RSTTTL = st.rstTTL
	res.ICMPInfo = st.icmpInfo

	res.SIDMatch = "-"
	if st.serverHelloSeen {
		switch {
		case len(st.serverHelloSID) > 0 && len(realSID) > 0 && bytes.Equal(st.serverHelloSID, realSID):
			res.SIDMatch = "REAL"
		case len(st.serverHelloSID) > 0 && len(decoySID) > 0 && bytes.Equal(st.serverHelloSID, decoySID):
			res.SIDMatch = "DECOY"
		default:
			res.SIDMatch = "OTHER"
		}
	}
	return res
}

type portObservation struct {
	synackTTL       uint8
	dataACKSeen     bool
	serverHelloSeen bool
	serverHelloTTL  uint8
	serverHelloSID  []byte
	tlsAlertSeen    bool
	rstSeen         bool
	rstTTL          uint8
	icmpInfo        string
}

type inboundObserver struct {
	mu       sync.Mutex
	ports    map[uint16]portObservation
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
	closeFn  func()
}

func (o *inboundObserver) recordPacket(raw []byte) {
	if len(raw) >= 20 && (raw[0]>>4) == 4 && raw[9] == 1 {
		if icmpType, srcIP, innerPort, ok := packet.ParseICMPInnerSrcPort(raw); ok {
			o.mu.Lock()
			st := o.ports[innerPort]
			if st.icmpInfo == "" {
				st.icmpInfo = fmt.Sprintf("t%d@%s", icmpType, srcIP)
			}
			o.ports[innerPort] = st
			o.mu.Unlock()
		}
		return
	}

	p, perr := packet.ParsePacket(raw)
	if perr != nil {
		return
	}
	o.mu.Lock()
	st := o.ports[p.DstPort]
	if p.Flags&packet.TCPFlagSYN != 0 && p.Flags&packet.TCPFlagACK != 0 {
		st.synackTTL = p.IPTTL
	} else if p.Flags&packet.TCPFlagRST != 0 {
		st.rstSeen = true
		st.rstTTL = p.IPTTL
	} else if p.Flags&packet.TCPFlagACK != 0 {
		st.dataACKSeen = true
		if len(p.Payload) >= 6 && p.Payload[0] == 0x16 && p.Payload[5] == 0x02 {
			st.serverHelloSeen = true
			st.serverHelloTTL = p.IPTTL
			if sid, ok := decoy.ExtractServerHelloSessionID(p.Payload); ok {
				st.serverHelloSID = sid
			}
		}
		if len(p.Payload) >= 1 && p.Payload[0] == 0x15 {
			st.tlsAlertSeen = true
		}
	}
	o.ports[p.DstPort] = st
	o.mu.Unlock()
}

func (o *inboundObserver) snapshot(localPort uint16) portObservation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ports[localPort]
}

func (o *inboundObserver) close() {
	o.stopOnce.Do(func() {
		close(o.stopCh)
		if o.closeFn != nil {
			o.closeFn()
		}
		o.wg.Wait()
	})
}
