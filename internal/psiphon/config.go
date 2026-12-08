package psiphon

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"c2ray/internal/model"
)

const (
	DefaultListenPort           = 1821
	DefaultReadyTimeoutSecs     = 180
	DefaultPropagationChannelID = "FFFFFFFFFFFFFFFF"
	DefaultSponsorID            = "FFFFFFFFFFFFFFFF"
	DefaultServerListURL        = "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
	DefaultServerListSignatureKey = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
		"5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
		"OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
		"LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
		"/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
		"stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
		"geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
		"u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
		"31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
		"KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
)

var (
	CDNProtocols = []string{
		"FRONTED-MEEK-CDN-OSSH",
		"FRONTED-MEEK-CDN-HTTP-OSSH",
		"FRONTED-MEEK-CDN-QUIC-OSSH",
	}

	NonInproxyProtocols = []string{
		"SSH",
		"OSSH",
		"TLS-OSSH",
		"UNFRONTED-MEEK-OSSH",
		"UNFRONTED-MEEK-HTTPS-OSSH",
		"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
		"QUIC-OSSH",
		"SHADOWSOCKS-OSSH",
		"FRONTED-MEEK-OSSH",
		"FRONTED-MEEK-CDN-OSSH",
		"FRONTED-MEEK-HTTP-OSSH",
		"FRONTED-MEEK-CDN-HTTP-OSSH",
		"FRONTED-MEEK-QUIC-OSSH",
		"FRONTED-MEEK-CDN-QUIC-OSSH",
	}

	ChainedTCPProtocols = []string{
		"SSH",
		"OSSH",
		"TLS-OSSH",
		"UNFRONTED-MEEK-OSSH",
		"UNFRONTED-MEEK-HTTPS-OSSH",
		"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
		"SHADOWSOCKS-OSSH",
		"FRONTED-MEEK-OSSH",
		"FRONTED-MEEK-CDN-OSSH",
		"FRONTED-MEEK-HTTP-OSSH",
		"FRONTED-MEEK-CDN-HTTP-OSSH",
	}

	BuiltInCDNSets = []string{
		"built-in-curated-fronting",
		"built-in-cloudflare",
		"built-in-cloudfront",
		"built-in-fastly",
		"built-in-psiphon-akamai",
		"built-in-psiphon-bunny",
		"built-in-vercel",
		"built-in-github",
		"built-in-google",
		"built-in-legacy-android-overrides",
	}
)

// RunOptions controls runtime parameters when generating a psiphon-tunnel-core config.
type RunOptions struct {
	Mode             string // "bridge" (default) or "standalone"
	ListenPort       int
	UpstreamURL      string
	Inbounds         model.InboundSettings
	PsiphonDir       string
	MaterializeFiles bool
}

// NormalizeConfig returns a non-nil copy of p.Settings.Psiphon with defaults populated.
func NormalizeConfig(p model.Profile) model.PsiphonProfileConfig {
	var pc model.PsiphonProfileConfig
	if p.Settings.Psiphon != nil {
		pc = *p.Settings.Psiphon
	}
	pc.RunMode = strings.ToLower(strings.TrimSpace(pc.RunMode))
	if pc.RunMode != "standalone" {
		pc.RunMode = "bridge"
	}
	pc.Region = NormalizeRegion(pc.Region)
	pc.Mode = strings.ToLower(strings.TrimSpace(pc.Mode))
	switch pc.Mode {
	case "cdn", "fronted":
		pc.Mode = "cdn"
	case "direct", "plain":
		pc.Mode = "direct"
	default:
		pc.Mode = "auto"
	}
	if pc.ReadyTimeoutSecs <= 0 {
		pc.ReadyTimeoutSecs = DefaultReadyTimeoutSecs
	} else if pc.ReadyTimeoutSecs > 86400 {
		pc.ReadyTimeoutSecs = 86400
	}
	return pc
}

// NormalizeRegion normalizes a 2-letter ISO country code or returns empty string if invalid/auto.
func NormalizeRegion(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if len(s) != 2 {
		return ""
	}
	for i := 0; i < 2; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return ""
		}
	}
	return s
}

// StripJSONC removes /* ... */ and // ... comments outside JSON string literals.
func StripJSONC(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	inString := false
	escaped := false

	for i := 0; i < len(text); i++ {
		c := text[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}

		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(text) {
			next := text[i+1]
			if next == '*' {
				i += 2
				for i+1 < len(text) && !(text[i] == '*' && text[i+1] == '/') {
					i++
				}
				i++ // skip '/'
				out.WriteByte(' ')
				continue
			}
			if next == '/' {
				i += 2
				for i < len(text) && text[i] != '\n' {
					i++
				}
				if i < len(text) {
					out.WriteByte('\n')
				}
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func splitCandidates(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		t := strings.TrimSpace(f)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func clientPlatform() string {
	sys := "Linux"
	switch runtime.GOOS {
	case "windows":
		sys = "Windows"
	case "darwin":
		sys = "macOS"
	case "android":
		sys = "Android"
	}
	return sys + "_c2ray"
}

func selectProtocols(pc model.PsiphonProfileConfig, throughProxy bool) ([]string, bool, []string) {
	var warnings []string
	var protos []string

	if len(pc.LimitProtocols) > 0 {
		for _, p := range pc.LimitProtocols {
			tp := strings.ToUpper(strings.TrimSpace(p))
			if tp == "" {
				continue
			}
			if throughProxy && (strings.Contains(tp, "QUIC") || strings.HasPrefix(tp, "INPROXY")) {
				warnings = append(warnings, fmt.Sprintf("Skipped UDP/inproxy protocol %q because Psiphon is chained through an upstream proxy", tp))
				continue
			}
			protos = append(protos, tp)
		}
		if len(protos) == 0 {
			protos = append([]string(nil), ChainedTCPProtocols...)
		}
		return protos, throughProxy || pc.Mode != "auto", warnings
	}

	if throughProxy {
		switch pc.Mode {
		case "cdn":
			for _, p := range CDNProtocols {
				if !strings.Contains(p, "QUIC") {
					protos = append(protos, p)
				}
			}
		case "direct":
			for _, p := range ChainedTCPProtocols {
				if !strings.HasPrefix(p, "FRONTED") {
					protos = append(protos, p)
				}
			}
		default:
			protos = append([]string(nil), ChainedTCPProtocols...)
		}
		return protos, true, warnings
	}

	switch pc.Mode {
	case "cdn":
		return append([]string(nil), CDNProtocols...), true, warnings
	case "direct":
		for _, p := range NonInproxyProtocols {
			if !strings.HasPrefix(p, "FRONTED") {
				protos = append(protos, p)
			}
		}
		return protos, true, warnings
	default:
		return append([]string(nil), NonInproxyProtocols...), false, warnings
	}
}

// BuildConfig constructs the psiphon-tunnel-core JSON config, optional server entries file, and non-fatal warnings.
func BuildConfig(p model.Profile, opts RunOptions) (string, string, []string, error) {
	pc := NormalizeConfig(p)
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != "standalone" {
		mode = "bridge"
	}

	listenPort := opts.ListenPort
	if listenPort <= 0 {
		listenPort = DefaultListenPort
	}
	if mode == "standalone" && opts.Inbounds.SocksPort > 0 {
		listenPort = opts.Inbounds.SocksPort
	}

	stateDir := strings.TrimSpace(opts.PsiphonDir)
	if stateDir == "" {
		stateDir = "."
	}
	if abs, err := filepath.Abs(stateDir); err == nil {
		stateDir = abs
	}

	propID := strings.TrimSpace(pc.PropagationChannelID)
	if propID == "" {
		propID = DefaultPropagationChannelID
	}
	sponsorID := strings.TrimSpace(pc.SponsorID)
	if sponsorID == "" {
		sponsorID = DefaultSponsorID
	}
	serverListURL := strings.TrimSpace(pc.ServerListURL)
	if serverListURL == "" {
		serverListURL = DefaultServerListURL
	}

	cfg := map[string]any{
		"PropagationChannelId":                      propID,
		"SponsorId":                                 sponsorID,
		"ClientPlatform":                            clientPlatform(),
		"ClientVersion":                             "1",
		"RemoteServerListURLs":                      []any{map[string]any{"URL": base64.StdEncoding.EncodeToString([]byte(serverListURL))}},
		"RemoteServerListSignaturePublicKey":        DefaultServerListSignatureKey,
		"InproxyTunnelProtocolPreferProbability":    0.0,
		"InproxyTunnelProtocolSelectionProbability": 0.0,
	}

	// CDN Fronting configuration
	cdnIPs := splitCandidates(pc.CDNIPs)
	cdnSNI := splitCandidates(pc.CDNSNI)
	var cdnSets []string
	for _, s := range pc.CDNSets {
		if t := strings.TrimSpace(s); t != "" {
			cdnSets = append(cdnSets, t)
		}
	}
	if len(cdnIPs) > 0 {
		spec := map[string]any{
			"IPCandidates": cdnIPs,
		}
		if len(cdnSNI) > 0 {
			spec["SNIServerNames"] = cdnSNI
		}
		cfg["FrontedMeekCDNScanSpec"] = spec
	}
	useBuiltIn := len(cdnIPs) == 0 || len(cdnSets) > 0
	if pc.UseBuiltInCDNSpec != nil {
		useBuiltIn = *pc.UseBuiltInCDNSpec
	}
	if useBuiltIn {
		cfg["FrontedMeekCDNScanUseBuiltInSpec"] = true
	}
	if len(cdnSets) > 0 {
		cfg["FrontedMeekCDNScanBuiltInSets"] = cdnSets
	}

	throughProxy := strings.TrimSpace(opts.UpstreamURL) != ""
	protos, defaultDisableTactics, warnings := selectProtocols(pc, throughProxy)
	cfg["LimitTunnelProtocols"] = protos

	disableTactics := defaultDisableTactics
	if pc.DisableTactics != nil {
		disableTactics = *pc.DisableTactics
		if throughProxy && !disableTactics {
			warnings = append(warnings, "DisableTactics is false while chained through an upstream proxy; non-root Linux/Container environments may fail BPF socket tactics")
		}
	}
	if disableTactics {
		cfg["DisableTactics"] = true
	}

	// Optional user JSON/JSONC overlay
	if rawOverlay := strings.TrimSpace(pc.CustomConfigJSON); rawOverlay != "" {
		var overlay map[string]any
		if err := json.Unmarshal([]byte(StripJSONC(rawOverlay)), &overlay); err != nil {
			return "", "", warnings, fmt.Errorf("invalid psiphon custom_config_json: %w", err)
		}
		for k, v := range overlay {
			cfg[k] = v
		}
	}

	// Authoritative runtime bindings applied after overlay
	cfg["DataRootDirectory"] = stateDir
	cfg["LocalSocksProxyPort"] = listenPort
	cfg["EmitDiagnosticNotices"] = true
	cfg["EmitDiagnosticNetworkParameters"] = true
	cfg["EmitServerAlerts"] = true
	cfg["EmitBytesTransferred"] = false

	if mode == "standalone" {
		if opts.Inbounds.AllowLAN {
			cfg["ListenInterface"] = "any"
		} else {
			deleteCaseInsensitive(cfg, "ListenInterface")
		}
		if opts.Inbounds.HTTPPort > 0 {
			cfg["LocalHttpProxyPort"] = opts.Inbounds.HTTPPort
			cfg["DisableLocalHTTPProxy"] = false
		} else {
			cfg["DisableLocalHTTPProxy"] = true
		}
	} else {
		deleteCaseInsensitive(cfg, "ListenInterface")
		cfg["DisableLocalHTTPProxy"] = true
	}

	if pc.Region != "" {
		cfg["EgressRegion"] = pc.Region
	}
	if throughProxy {
		cfg["UpstreamProxyURL"] = strings.TrimSpace(opts.UpstreamURL)
	}

	var entriesPath string
	if opts.MaterializeFiles && strings.TrimSpace(pc.ServerEntries) != "" {
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			return "", "", warnings, fmt.Errorf("create psiphon state dir: %w", err)
		}
		entriesPath = filepath.Join(stateDir, "server_entries.txt")
		if err := os.WriteFile(entriesPath, []byte(strings.TrimSpace(pc.ServerEntries)+"\n"), 0o600); err != nil {
			return "", "", warnings, fmt.Errorf("write psiphon server_entries.txt: %w", err)
		}
	}

	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", "", warnings, err
	}
	return string(b), entriesPath, warnings, nil
}

func deleteCaseInsensitive(m map[string]any, key string) {
	for k := range m {
		if strings.EqualFold(k, key) {
			delete(m, k)
		}
	}
}
