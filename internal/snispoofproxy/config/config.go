package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DNSConfig controls optional DNS fallback resolution for SNI hostnames.
type DNSConfig struct {
	Enabled   bool `json:"enabled"`
	TimeoutMs int  `json:"timeout_ms"`
}

// SpoofConfig controls WinDivert SNI spoofing drop modes and decoy payload generation.
type SpoofConfig struct {
	DropMode         string   `json:"drop_mode"`
	RotatePool       []string `json:"rotate_pool,omitempty"`
	SettleMinMs      int      `json:"settle_min_ms"`
	SettleMaxMs      int      `json:"settle_max_ms"`
	D222SplitMode    string   `json:"d222_split_mode,omitempty"`
	TTL              int      `json:"ttl"`
	TTLMin           int      `json:"ttl_min"`
	TTLMax           int      `json:"ttl_max"`
	PayloadMode      string   `json:"payload_mode"`
	PayloadPool      []string `json:"payload_pool,omitempty"`
	HexPayload       string   `json:"hex_payload"`
	SNIPool          []string `json:"sni_pool"`
	InjectDelayMinMs int      `json:"inject_delay_min_ms"`
	InjectDelayMaxMs int      `json:"inject_delay_max_ms"`
	RandomizePadding bool     `json:"randomize_padding"`
	MaxExtraPad      int      `json:"max_extra_pad"`
	IPIDDeltaRange   int      `json:"ip_id_delta_range"`
	ProbeTargetSNI   string   `json:"probe_target_sni"`
	QueueNum         uint16   `json:"queue_num,omitempty"`
}

// DefaultRotatePool returns the 7 verified TTL-independent Stage-2 (6/6) drop mechanisms.
func DefaultRotatePool() []string {
	return []string{
		"md5sig+d222",
		"ipopt-ra+d222",
		"ipopt-rr+d222",
		"ipopt-ts+d222",
		"ipopt-sec+d222",
		"ipopt-ts36+d222",
		"ipopt-rr39+d222",
	}
}

// DefaultRotateTTLPool returns the 7 TTL-independent drop modes plus verified TTL 9 and 10 modes.
func DefaultRotateTTLPool() []string {
	return append(DefaultRotatePool(), "ttl:9+d222", "ttl:10+d222")
}

// LogConfig controls structured logging verbosity and encoding.
type LogConfig struct {
	Level string `json:"level"`
	JSON  bool   `json:"json"`
}

// Config holds all runtime settings for sni-spoof.
type Config struct {
	Listen       string            `json:"listen"`
	Target       string            `json:"target,omitempty"`
	Destinations map[string]string `json:"destinations,omitempty"`
	Fallback     string            `json:"fallback,omitempty"`
	DNS          DNSConfig         `json:"dns"`
	Spoof        SpoofConfig       `json:"spoof"`
	TimeoutMs    int               `json:"timeout_ms"`
	Log          LogConfig         `json:"log"`

	Verbose bool `json:"-"`
	DryRun  bool `json:"-"`
}

// Default returns a Config populated with safe, high-speed defaults.
func Default() Config {
	return Config{
		Listen:       "127.0.0.1:40443",
		Target:       "",
		Destinations: map[string]string{},
		Fallback:     "104.17.148.22:443",
		DNS: DNSConfig{
			Enabled:   false,
			TimeoutMs: 2000,
		},
		Spoof: SpoofConfig{
			DropMode:         "auto",
			SettleMinMs:      10,
			SettleMaxMs:      50,
			D222SplitMode:    "decoy",
			TTL:              8,
			TTLMin:           5,
			TTLMax:           12,
			PayloadMode:      "clienthello",
			HexPayload:       "",
			SNIPool:          []string{"www.speedtest.net"},
			InjectDelayMinMs: 2,
			InjectDelayMaxMs: 5,
			RandomizePadding: false,
			MaxExtraPad:      128,
			IPIDDeltaRange:   64,
			ProbeTargetSNI:   "pages.dev",
			QueueNum:         222,
		},
		TimeoutMs: 10000,
		Log: LogConfig{
			Level: "info",
			JSON:  false,
		},
	}
}

// Timeout returns the connection read/dial timeout.
func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutMs) * time.Millisecond
}

// DNSTimeout returns the DNS lookup timeout.
func (c Config) DNSTimeout() time.Duration {
	return time.Duration(c.DNS.TimeoutMs) * time.Millisecond
}

// TargetPorts returns the sorted unique destination ports configured in Destinations and Fallback
// (always including 443 when DNS is enabled or no explicit destinations exist).
func (c Config) TargetPorts() []uint16 {
	seen := make(map[uint16]struct{})
	addAddr := func(addr string) {
		if addr == "" {
			return
		}
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return
		}
		p, perr := strconv.Atoi(portStr)
		if perr == nil && p >= 1 && p <= 65535 {
			seen[uint16(p)] = struct{}{}
		}
	}
	for _, v := range c.Destinations {
		addAddr(v)
	}
	addAddr(c.Fallback)
	if c.DNS.Enabled || len(seen) == 0 {
		seen[443] = struct{}{}
	}
	ports := make([]uint16, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

// NormalizeHostPort validates and normalizes a host[:port] string, applying defaultPort when omitted.
func NormalizeHostPort(raw, defaultPort string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}

	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", fmt.Errorf("missing host in %q", raw)
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %q in %q", portStr, raw)
		}
		return net.JoinHostPort(host, strconv.Itoa(p)), nil
	}

	if ip := net.ParseIP(s); ip != nil {
		return net.JoinHostPort(ip.String(), defaultPort), nil
	}

	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if ip := net.ParseIP(inner); ip != nil {
			return net.JoinHostPort(ip.String(), defaultPort), nil
		}
		return "", fmt.Errorf("invalid IPv6 address %q", raw)
	}

	if !strings.ContainsAny(s, ": \t\r\n") {
		return net.JoinHostPort(s, defaultPort), nil
	}

	return "", fmt.Errorf("invalid host:port %q", raw)
}

// ParseJSON unmarshals JSON bytes on top of Default(), stripping an optional UTF-8 BOM.
func ParseJSON(data []byte) (Config, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cfg := Default()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config JSON: %w", err)
	}
	if cfg.Destinations == nil {
		cfg.Destinations = map[string]string{}
	}
	if strings.TrimSpace(cfg.Target) != "" {
		cfg.Fallback = cfg.Target
	}
	return cfg, nil
}

// LoadFile reads a JSON config file, parses it, and validates the result.
func LoadFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := ParseJSON(data)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadFromArgs parses CLI flags, optionally loads --config, applies only explicitly
// set CLI flags over JSON values, and validates the resulting Config.
func LoadFromArgs(args []string, stderr io.Writer) (Config, error) {
	fs := flag.NewFlagSet("sni-spoof", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}

	var (
		listen      = fs.String("listen", "127.0.0.1:40443", "Local transparent TCP listen address (host:port)")
		configPath  = fs.String("config", "", "Path to JSON configuration file")
		dropMode      = fs.String("drop-mode", "auto", "Decoy drop mode (rotate, rotate-ttl, auto, auto-ipopt, auto-ttl, auto-hybrid, md5sig+d222@0ms, ipopt-*, ttl, badsum)")
		rotatePool    = fs.String("rotate-pool", "", "Comma-separated drop modes for --drop-mode=rotate")
		settleMinMs   = fs.Int("settle-min-ms", 10, "Minimum randomized settle delay in ms for +d222 rotation (0..2000)")
		settleMaxMs   = fs.Int("settle-max-ms", 50, "Maximum randomized settle delay in ms for +d222 rotation (0..2000)")
		d222SplitMode = fs.String("d222-split-mode", "decoy", "Decoy222 TLS split boundary mode (decoy, sni)")
		ttlVal        = fs.Int("ttl", 8, "IPv4 TTL for decoy when --drop-mode=ttl (1..64)")
		payloadMode   = fs.String("payload-mode", "clienthello", "Decoy payload mode (clienthello, hex, http)")
		payloadPool   = fs.String("payload-pool", "", "Comma-separated payload modes to rotate per connection (clienthello,hex,http)")
		hexPayload    = fs.String("hex-payload", "", "Custom hex payload for --payload-mode=hex")
		sniDecoy    = fs.String("sni-decoy", "", "Comma-separated whitelisted SNI pool override")
		target      = fs.String("target", "", "Target Cloudflare IP:port (alias for --fallback)")
		fallback    = fs.String("fallback", "104.17.148.22:443", "Fallback destination address (ip:port)")
		dnsEnabled  = fs.Bool("dns-enabled", false, "Enable DNS lookup fallback for unknown SNI hostnames")
		verbose     = fs.Bool("verbose", false, "Enable verbose debug logging")
		jsonLog     = fs.Bool("json-log", false, "Emit logs in JSON format")
		dryRun      = fs.Bool("dry-run", false, "Observe ClientHello and log packet parameters without injecting decoys")
	)

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	cfg := Default()
	if strings.TrimSpace(*configPath) != "" {
		data, err := os.ReadFile(*configPath)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", *configPath, err)
		}
		cfg, err = ParseJSON(data)
		if err != nil {
			return Config{}, err
		}
	}

	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "listen":
			cfg.Listen = *listen
		case "drop-mode":
			cfg.Spoof.DropMode = *dropMode
		case "rotate-pool":
			var pool []string
			for _, part := range strings.Split(*rotatePool, ",") {
				if p := strings.TrimSpace(part); p != "" {
					pool = append(pool, p)
				}
			}
			cfg.Spoof.RotatePool = pool
		case "settle-min-ms":
			cfg.Spoof.SettleMinMs = *settleMinMs
		case "settle-max-ms":
			cfg.Spoof.SettleMaxMs = *settleMaxMs
		case "d222-split-mode":
			cfg.Spoof.D222SplitMode = *d222SplitMode
		case "ttl":
			cfg.Spoof.TTL = *ttlVal
		case "payload-mode":
			cfg.Spoof.PayloadMode = *payloadMode
		case "payload-pool":
			var pp []string
			for _, part := range strings.Split(*payloadPool, ",") {
				if p := strings.TrimSpace(part); p != "" {
					pp = append(pp, p)
				}
			}
			cfg.Spoof.PayloadPool = pp
		case "hex-payload":
			cfg.Spoof.HexPayload = *hexPayload
		case "sni-decoy":
			var pool []string
			for _, part := range strings.Split(*sniDecoy, ",") {
				if p := strings.TrimSpace(part); p != "" {
					pool = append(pool, p)
				}
			}
			cfg.Spoof.SNIPool = pool
		case "target":
			cfg.Target = *target
			cfg.Fallback = *target
		case "fallback":
			cfg.Fallback = *fallback
			cfg.Target = *fallback
		case "dns-enabled":
			cfg.DNS.Enabled = *dnsEnabled
		case "verbose":
			cfg.Verbose = *verbose
		case "json-log":
			cfg.Log.JSON = *jsonLog
		case "dry-run":
			cfg.DryRun = *dryRun
		}
	})

	if cfg.Verbose {
		cfg.Log.Level = "debug"
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks all configuration fields and normalizes addresses and mode names.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return fmt.Errorf("listen address cannot be empty")
	}
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", c.Listen, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("missing host in listen address %q", c.Listen)
	}
	p, perr := strconv.Atoi(portStr)
	if perr != nil || p < 0 || p > 65535 {
		return fmt.Errorf("invalid listen port %q", portStr)
	}

	normDest := make(map[string]string, len(c.Destinations))
	for k, v := range c.Destinations {
		nk := strings.ToLower(strings.TrimSpace(k))
		if nk == "" {
			return fmt.Errorf("destinations map contains empty SNI key")
		}
		if _, exists := normDest[nk]; exists {
			return fmt.Errorf("duplicate destination key (case-insensitive): %q", nk)
		}
		nv, err := NormalizeHostPort(v, "443")
		if err != nil {
			return fmt.Errorf("invalid destination for %q (%q): %w", k, v, err)
		}
		normDest[nk] = nv
	}
	c.Destinations = normDest

	fb := strings.TrimSpace(c.Fallback)
	if fb == "" {
		fb = strings.TrimSpace(c.Target)
	}
	if fb != "" {
		nfb, err := NormalizeHostPort(fb, "443")
		if err != nil {
			return fmt.Errorf("invalid target/fallback %q: %w", fb, err)
		}
		c.Fallback = nfb
		c.Target = nfb
	} else {
		c.Fallback = ""
		c.Target = ""
	}

	if c.DNS.TimeoutMs < 0 {
		return fmt.Errorf("dns.timeout_ms cannot be negative")
	}
	if c.DNS.Enabled && c.DNS.TimeoutMs <= 0 {
		return fmt.Errorf("dns.timeout_ms must be positive when dns.enabled is true")
	}

	dm := strings.ToLower(strings.TrimSpace(c.Spoof.DropMode))
	switch dm {
	case "auto", "auto-ipopt", "auto-ttl", "auto-hybrid", "rotate", "rotate-ttl":
		c.Spoof.DropMode = dm
	default:
		if err := validateSingleDropMode(dm); err != nil {
			return fmt.Errorf("invalid spoof.drop_mode %q: %w", c.Spoof.DropMode, err)
		}
		c.Spoof.DropMode = dm
	}

	if len(c.Spoof.RotatePool) > 0 {
		cleanRP := make([]string, 0, len(c.Spoof.RotatePool))
		for _, item := range c.Spoof.RotatePool {
			m := strings.ToLower(strings.TrimSpace(item))
			if m == "" {
				continue
			}
			if err := validateSingleDropMode(m); err != nil {
				return fmt.Errorf("invalid spoof.rotate_pool entry %q: %w", item, err)
			}
			cleanRP = append(cleanRP, m)
		}
		if len(cleanRP) == 0 {
			return fmt.Errorf("spoof.rotate_pool contains only empty entries")
		}
		c.Spoof.RotatePool = cleanRP
	}

	if c.Spoof.SettleMinMs < 0 || c.Spoof.SettleMaxMs < c.Spoof.SettleMinMs || c.Spoof.SettleMaxMs > 2000 {
		return fmt.Errorf("invalid spoof settle range [%d, %d] (expected 0 <= min <= max <= 2000)", c.Spoof.SettleMinMs, c.Spoof.SettleMaxMs)
	}

	sm := strings.ToLower(strings.TrimSpace(c.Spoof.D222SplitMode))
	if sm == "" {
		sm = "decoy"
	}
	switch sm {
	case "decoy", "sni":
		c.Spoof.D222SplitMode = sm
	default:
		return fmt.Errorf("invalid spoof.d222_split_mode %q (expected decoy or sni)", c.Spoof.D222SplitMode)
	}

	if c.Spoof.TTL < 1 || c.Spoof.TTL > 64 {
		return fmt.Errorf("spoof.ttl must be in [1, 64] (got %d)", c.Spoof.TTL)
	}
	if c.Spoof.TTLMin < 1 || c.Spoof.TTLMax < c.Spoof.TTLMin || c.Spoof.TTLMax > 64 {
		return fmt.Errorf("invalid spoof TTL range [%d, %d]", c.Spoof.TTLMin, c.Spoof.TTLMax)
	}

	pm := strings.ToLower(strings.TrimSpace(c.Spoof.PayloadMode))
	switch pm {
	case "clienthello", "hex", "http":
		c.Spoof.PayloadMode = pm
	default:
		return fmt.Errorf("invalid spoof.payload_mode %q (expected clienthello, hex, or http)", c.Spoof.PayloadMode)
	}

	if len(c.Spoof.PayloadPool) > 0 {
		cleanPP := make([]string, 0, len(c.Spoof.PayloadPool))
		for _, item := range c.Spoof.PayloadPool {
			m := strings.ToLower(strings.TrimSpace(item))
			switch m {
			case "clienthello", "hex", "http":
				cleanPP = append(cleanPP, m)
			default:
				return fmt.Errorf("invalid spoof.payload_pool entry %q (expected clienthello, hex, or http)", item)
			}
		}
		c.Spoof.PayloadPool = cleanPP
	}

	if strings.TrimSpace(c.Spoof.HexPayload) != "" {
		rawHex := strings.TrimPrefix(strings.TrimSpace(c.Spoof.HexPayload), "0x")
		rawHex = strings.ReplaceAll(rawHex, " ", "")
		decoded, herr := hex.DecodeString(rawHex)
		if herr != nil {
			return fmt.Errorf("invalid spoof.hex_payload: %w", herr)
		}
		if len(decoded) == 0 || len(decoded) > 1350 {
			return fmt.Errorf("spoof.hex_payload decoded length %d out of [1, 1350]", len(decoded))
		}
		c.Spoof.HexPayload = rawHex
	}

	if len(c.Spoof.SNIPool) == 0 {
		return fmt.Errorf("spoof.sni_pool cannot be empty")
	}
	cleanPool := make([]string, 0, len(c.Spoof.SNIPool))
	for _, s := range c.Spoof.SNIPool {
		ts := strings.TrimSpace(s)
		if ts != "" {
			cleanPool = append(cleanPool, ts)
		}
	}
	if len(cleanPool) == 0 {
		return fmt.Errorf("spoof.sni_pool contains only empty entries")
	}
	c.Spoof.SNIPool = cleanPool

	if c.Spoof.InjectDelayMinMs < 0 || c.Spoof.InjectDelayMaxMs < c.Spoof.InjectDelayMinMs {
		return fmt.Errorf("invalid spoof inject delay range [%d, %d]", c.Spoof.InjectDelayMinMs, c.Spoof.InjectDelayMaxMs)
	}
	if c.Spoof.MaxExtraPad < 0 || c.Spoof.MaxExtraPad > 900 {
		return fmt.Errorf("spoof.max_extra_pad (%d) must be in [0, 900]", c.Spoof.MaxExtraPad)
	}
	if c.Spoof.IPIDDeltaRange < 0 {
		return fmt.Errorf("spoof.ip_id_delta_range cannot be negative")
	}
	if strings.TrimSpace(c.Spoof.ProbeTargetSNI) == "" {
		c.Spoof.ProbeTargetSNI = "discord.com"
	}

	if c.TimeoutMs <= 0 {
		return fmt.Errorf("timeout_ms must be positive (got %d)", c.TimeoutMs)
	}

	lvl := strings.ToLower(strings.TrimSpace(c.Log.Level))
	if lvl == "" {
		lvl = "info"
	}
	switch lvl {
	case "debug", "info", "warn", "error":
		c.Log.Level = lvl
	default:
		return fmt.Errorf("invalid log.level %q (expected debug, info, warn, error)", c.Log.Level)
	}

	return nil
}

func validateSingleDropMode(dm string) error {
	baseDM := dm
	for {
		if idx := strings.LastIndex(baseDM, "@"); idx != -1 {
			suf := baseDM[idx+1:]
			if !strings.HasSuffix(suf, "ms") {
				return fmt.Errorf("invalid delay suffix %q", suf)
			}
			v, err := strconv.Atoi(strings.TrimSuffix(suf, "ms"))
			if err != nil || v < 0 || v > 2000 {
				return fmt.Errorf("invalid delay override %q", suf)
			}
			baseDM = baseDM[:idx]
			continue
		}
		if strings.HasSuffix(baseDM, "+frag") {
			baseDM = strings.TrimSuffix(baseDM, "+frag")
			continue
		}
		if strings.HasSuffix(baseDM, "+rto") {
			baseDM = strings.TrimSuffix(baseDM, "+rto")
			continue
		}
		if strings.HasSuffix(baseDM, "+hex") {
			baseDM = strings.TrimSuffix(baseDM, "+hex")
			continue
		}
		if strings.HasSuffix(baseDM, "+wseq") {
			baseDM = strings.TrimSuffix(baseDM, "+wseq")
			continue
		}
		if strings.HasSuffix(baseDM, "+d222") {
			baseDM = strings.TrimSuffix(baseDM, "+d222")
			continue
		}
		break
	}
	switch baseDM {
	case "ipopt-nop", "ipopt-nop40", "ipopt-ra", "ipopt-rr", "ipopt-rr39",
		"ipopt-ts", "ipopt-ts36", "ipopt-lsrr", "ipopt-ssrr", "ipopt-exp",
		"ipopt-sec", "ttl", "badsum", "md5sig":
		return nil
	default:
		if strings.HasPrefix(baseDM, "ttl:") {
			v, err := strconv.Atoi(strings.TrimPrefix(baseDM, "ttl:"))
			if err != nil || v < 1 || v > 64 {
				return fmt.Errorf("invalid ttl %q", baseDM)
			}
			return nil
		}
		return fmt.Errorf("unsupported mode %q", dm)
	}
}
