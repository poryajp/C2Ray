package aether

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"

	"c2ray/internal/model"
)

const (
	DefaultListenPort = 1819
	DefaultMasqueSNI  = "www.cloudflare.com"
	DefaultECHDNS     = "udp://1.1.1.1"
	DefaultECHDomain  = "cloudflare-ech.com"
)

const (
	chromeEightSigalgs = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:" +
		"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512"
	chromeTrustAnchors = "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:" +
		"44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:" +
		"52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:" +
		"11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15"
)

// RunOptions controls runtime flags injected when launching an Aether process.
type RunOptions struct {
	ListenPort               int
	ConfigPath               string
	UpstreamURL              string
	SOMark                   int
	LogLevel                 string
	ScanOnly                 bool
	PsiphonBinPath           string
	PsiphonBindPort          int
	PsiphonStateDir          string
	PsiphonConfigPath        string
	PsiphonServerEntriesPath string
}

// NormalizeConfig returns a non-nil copy of p.Settings.Aether with defaults populated.
func NormalizeConfig(p model.Profile) model.AetherProfileConfig {
	var ac model.AetherProfileConfig
	if p.Settings.Aether != nil {
		ac = *p.Settings.Aether
	}
	ac.Protocol = strings.ToLower(strings.TrimSpace(ac.Protocol))
	switch ac.Protocol {
	case "masque", "wg", "wg-over-masque", "gool", "mim":
	case "wireguard", "warp":
		ac.Protocol = "wg"
	case "gool-classic", "wiw", "warp-in-warp":
		ac.Protocol = "gool"
	case "masque-in-masque":
		ac.Protocol = "mim"
	default:
		ac.Protocol = "masque"
	}
	ac.Transport = strings.ToLower(strings.TrimSpace(ac.Transport))
	if ac.Transport != "h2" {
		ac.Transport = "h3"
	}
	ac.ScanMode = strings.ToLower(strings.TrimSpace(ac.ScanMode))
	if ac.ScanMode == "stealth" {
		ac.ScanMode = "verified"
	}
	switch ac.ScanMode {
	case "turbo", "balanced", "thorough", "verified", "ironclad":
	default:
		ac.ScanMode = "balanced"
	}
	ac.Noize = strings.ToLower(strings.TrimSpace(ac.Noize))
	switch ac.Noize {
	case "auto", "off", "light", "firewall", "balanced", "gfw", "aggressive":
	default:
		ac.Noize = "auto"
	}
	ac.IPVersion = strings.ToLower(strings.TrimSpace(ac.IPVersion))
	switch ac.IPVersion {
	case "v4", "v6", "both":
	default:
		ac.IPVersion = "v4"
	}
	ac.Fingerprint = strings.ToLower(strings.TrimSpace(ac.Fingerprint))
	switch ac.Fingerprint {
	case "chrome", "chrome-120", "firefox", "semi-python", "go":
	default:
		ac.Fingerprint = "chrome"
	}
	ac.Opener = strings.ToLower(strings.TrimSpace(ac.Opener))
	switch ac.Opener {
	case "stun", "quic-v2":
	case "off", "none":
		ac.Opener = "off"
	default:
		ac.Opener = "auto"
	}
	if kind, normVia := HandshakeViaKind(ac.HandshakeVia); kind == "region" {
		ac.HandshakeVia = normVia
	} else {
		ac.HandshakeVia = strings.TrimSpace(ac.HandshakeVia)
	}
	ac.NAT64 = NormalizeNAT64(ac.NAT64)
	ac.PsiphonMode = strings.ToLower(strings.TrimSpace(ac.PsiphonMode))
	switch ac.PsiphonMode {
	case "chain", "reverse", "only":
	default:
		ac.PsiphonMode = ""
	}
	return ac
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// HandshakeViaKind classifies a --handshake-via value as "", "region", "proxy", or "invalid".
func HandshakeViaKind(raw string) (kind string, normalized string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", ""
	}
	if len(trimmed) == 2 && isASCIIAlpha(trimmed[0]) && isASCIIAlpha(trimmed[1]) {
		return "region", strings.ToUpper(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err == nil && u.Host != "" {
		switch strings.ToLower(u.Scheme) {
		case "socks5", "socks5h", "http", "https":
			return "proxy", trimmed
		}
	}
	return "invalid", trimmed
}

// NeedsPsiphon reports whether an Aether profile requires the psiphon-tunnel-core binary.
func NeedsPsiphon(ac model.AetherProfileConfig) bool {
	if strings.TrimSpace(ac.PsiphonMode) != "" && !strings.EqualFold(strings.TrimSpace(ac.PsiphonMode), "off") {
		return true
	}
	if OverMasque(ac.Protocol) && !strings.EqualFold(strings.TrimSpace(ac.Transport), "h2") {
		kind, _ := HandshakeViaKind(ac.HandshakeVia)
		return kind == "region"
	}
	return false
}

// NormalizeNAT64 normalizes a --nat64 setting ("", "off", or comma-separated countries / IPv6 /96 prefixes).
func NormalizeNAT64(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "auto") || strings.HasPrefix(trimmed, "-") {
		return ""
	}
	if strings.EqualFold(trimmed, "off") {
		return "off"
	}
	tokens := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]bool, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if len(tok) == 2 && isASCIIAlpha(tok[0]) && isASCIIAlpha(tok[1]) {
			tok = strings.ToUpper(tok)
		}
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return strings.Join(out, ",")
}

// NormalizeMasqueSNI normalizes a single or comma-separated --masque-sni list (empty for blank or "auto").
func NormalizeMasqueSNI(raw string) (string, error) {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	cleaned := make([]string, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	hasAuto := false
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			return "", fmt.Errorf("invalid --masque-sni entry %q", tok)
		}
		if strings.EqualFold(tok, "auto") {
			hasAuto = true
			continue
		}
		low := strings.ToLower(tok)
		if !seen[low] {
			seen[low] = true
			cleaned = append(cleaned, tok)
		}
	}
	if len(cleaned) == 0 {
		return "", nil
	}
	if hasAuto {
		return "", errors.New("--masque-sni cannot combine 'auto' with custom domain names")
	}
	return strings.Join(cleaned, ","), nil
}

func normalizeRouteList(raw string) string {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		out = append(out, tok)
	}
	return strings.Join(out, ",")
}

func isIPv6AddressOrEndpoint(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

// OverMasque reports whether the Aether protocol uses a MASQUE carrier.
func OverMasque(protocol string) bool {
	return protocol == "masque" || protocol == "mim" || protocol == "wg-over-masque"
}

// TwoHops reports whether the Aether protocol uses outer+inner hops.
func TwoHops(protocol string) bool {
	return protocol == "gool" || protocol == "mim" || protocol == "wg-over-masque"
}

// FingerprintArgs expands a named BoringSSL ClientHello fingerprint preset (matching PattNG's AetherFingerprint).
func FingerprintArgs(fp string) []string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "chrome-120":
		return []string{
			"--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
			"--tls-groups", "X25519:P-256:P-384",
			"--tls-sigalgs", chromeEightSigalgs,
			"--tls-cert-compression", "brotli",
			"--tls-alps", "old",
			"--enable-ech-grease",
		}
	case "firefox":
		return []string{
			"--tls-ciphers", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" +
				"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:" +
				"AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
			"--tls13-ciphers", "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
			"--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
			"--tls-key-shares", "X25519MLKEM768:X25519:P-256",
			"--tls-sigalgs", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:" +
				"rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
			"--tls-cert-compression", "zlib:brotli:zstd",
			"--disable-grease",
			"--enable-ech-grease",
			"--disable-session-ticket",
			"--disable-extension-permutation",
		}
	case "semi-python":
		return []string{
			"--tls-ciphers", "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
				"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:" +
				"ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256",
			"--tls13-ciphers", "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
			"--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
			"--tls-sigalgs", "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:" +
				"ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
			"--disable-grease",
			"--disable-ocsp-stapling",
			"--disable-sct",
			"--disable-extension-permutation",
		}
	case "go":
		return []string{
			"--tls-ciphers", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" +
				"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:" +
				"ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA",
			"--tls-groups", "X25519MLKEM768:X25519:P-256:P-384:P-521",
			"--tls-sigalgs", "mldsa44:mldsa65:mldsa87:rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:" +
				"rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
			"--disable-grease",
			"--disable-session-ticket",
			"--disable-extension-permutation",
		}
	default: // chrome
		return []string{
			"--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
			"--tls-groups", "X25519MLKEM768:X25519:P-256:P-384",
			"--tls-sigalgs", "mldsa44:mldsa65:mldsa87:" + chromeEightSigalgs,
			"--tls-cert-compression", "brotli",
			"--tls-alps", "new",
			"--tls-trust-anchors", chromeTrustAnchors,
			"--tls-server-padding", "6000",
			"--enable-grease-sigalgs",
			"--enable-ech-grease",
		}
	}
}

// BuildArgs translates an Aether profile and RunOptions into the CLI arguments passed to the aether binary.
func BuildArgs(p model.Profile, opts RunOptions) ([]string, error) {
	ac := NormalizeConfig(p)
	listenPort := opts.ListenPort
	if listenPort <= 0 {
		listenPort = DefaultListenPort
	}
	logLevel := mapLogLevel(opts.LogLevel)
	if opts.ScanOnly {
		logLevel = "info"
	}

	// Optional hand-written CLI command override.
	if raw := strings.TrimSpace(ac.CustomArgs); raw != "" {
		tokens, err := SplitShellArgs(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid custom aether arguments: %w", err)
		}
		// Strip leading "aether" executable name if user pasted a full command.
		if len(tokens) > 0 && (strings.EqualFold(tokens[0], "aether") || strings.EqualFold(tokens[0], "aether.exe")) {
			tokens = tokens[1:]
		}
		hasCustomPsiphon := false
		for _, tok := range tokens {
			low := strings.ToLower(tok)
			if strings.HasPrefix(low, "--tor") {
				return nil, fmt.Errorf("flag %q is disabled (Tor integration is not enabled in c2ray)", tok)
			}
			if strings.HasPrefix(low, "--psiphon") || strings.HasPrefix(low, "--handshake-via") {
				hasCustomPsiphon = true
			}
		}
		if hasCustomPsiphon && opts.PsiphonBinPath != "" && !hasFlag(tokens, "--psiphon-bin") {
			tokens = append(tokens, "--psiphon-bin", opts.PsiphonBinPath)
		}
		if !hasFlag(tokens, "--bind") {
			tokens = append([]string{"--bind", fmt.Sprintf("127.0.0.1:%d", listenPort)}, tokens...)
		}
		if opts.ConfigPath != "" && !hasFlag(tokens, "--config") {
			tokens = append(tokens, "--config", opts.ConfigPath)
		}
		if opts.UpstreamURL != "" && !hasFlag(tokens, "--upstream") {
			tokens = append(tokens, "--upstream", opts.UpstreamURL)
		} else if opts.SOMark > 0 && runtime.GOOS == "linux" && !hasFlag(tokens, "--mark") && !hasFlag(tokens, "--upstream") {
			tokens = append(tokens, "--mark", strconv.Itoa(opts.SOMark))
		}
		if !hasFlag(tokens, "--log-level") && !hasFlag(tokens, "--verbose") {
			tokens = append(tokens, "--log-level", logLevel)
		}
		return tokens, nil
	}

	if ac.PsiphonMode == "only" && !opts.ScanOnly {
		args := []string{
			"--bind", fmt.Sprintf("127.0.0.1:%d", listenPort),
			"--psiphon-only",
		}
		args = appendPsiphonFlags(args, ac, opts, true)
		if v := normalizeRouteList(ac.RouteBlock); v != "" {
			args = append(args, "--route-block", v)
		}
		if v := normalizeRouteList(ac.RouteDirect); v != "" {
			args = append(args, "--route-direct", v)
		}
		if opts.UpstreamURL != "" {
			args = append(args, "--upstream", opts.UpstreamURL)
		} else if opts.SOMark > 0 && runtime.GOOS == "linux" {
			args = append(args, "--mark", strconv.Itoa(opts.SOMark))
		}
		args = append(args, "--log-level", logLevel)
		return args, nil
	}

	if ac.PsiphonMode == "reverse" && !opts.ScanOnly {
		if ac.Protocol == "wg" || ac.Protocol == "gool" {
			return nil, errors.New("--psiphon-reverse requires MASQUE over HTTP/2 (WireGuard and classic gool need UDP); use chain mode or switch protocol to MASQUE")
		}
		ac.Transport = "h2"
	}

	overMasque := OverMasque(ac.Protocol)
	overH2 := overMasque && ac.Transport == "h2"

	var handshakeKind, normHandshakeVia string
	if ac.HandshakeVia != "" {
		handshakeKind, normHandshakeVia = HandshakeViaKind(ac.HandshakeVia)
		if !opts.ScanOnly {
			if handshakeKind == "invalid" {
				return nil, errors.New("--handshake-via requires a 2-letter region code (e.g. DE) or a socks5:// / http:// proxy URL")
			}
			if !overMasque {
				return nil, errors.New("--handshake-via requires an HTTP/3 MASQUE protocol (masque, wg-over-masque, or mim)")
			}
			if overH2 || ac.PsiphonMode == "reverse" {
				return nil, errors.New("--handshake-via requires HTTP/3 (QUIC Connection Migration) and cannot be combined with HTTP/2 or --psiphon-reverse")
			}
			if ac.IPVersion == "v6" {
				return nil, errors.New("--handshake-via requires IPv4 gateways and cannot be used with IPv6-only (-6)")
			}
			if handshakeKind == "proxy" && opts.UpstreamURL != "" {
				return nil, errors.New("--handshake-via with a proxy URL cannot be combined with an upstream relay (--upstream)")
			}
			if (ac.Protocol == "masque" && isIPv6AddressOrEndpoint(p.Address)) ||
				(TwoHops(ac.Protocol) && isIPv6AddressOrEndpoint(ac.OuterEndpoint)) {
				return nil, errors.New("--handshake-via requires an IPv4 gateway endpoint")
			}
		} else {
			// Ensure endpoint scans only probe IPv4 gateways compatible with --handshake-via.
			ac.IPVersion = "v4"
		}
	}

	args := []string{
		"--bind", fmt.Sprintf("127.0.0.1:%d", listenPort),
	}
	if opts.ConfigPath != "" {
		args = append(args, "--config", opts.ConfigPath)
	}

	// Protocol mapping matching CluvexStudio/Aether v2.5.0 CLI:
	coreProto := ac.Protocol
	if ac.Protocol == "wg-over-masque" || ac.Protocol == "gool" {
		coreProto = "gool"
	}
	args = append(args, "--protocol", coreProto)
	if ac.Protocol == "gool" {
		args = append(args, "--gool-classic")
	}
	if ac.Protocol == "wg-over-masque" && ac.NAT64 != "" {
		args = append(args, "--nat64", ac.NAT64)
	}

	args = append(args, "--scan", ac.ScanMode)

	if ac.Noize != "" && ac.Noize != "auto" && !overH2 {
		args = append(args, "--noize", ac.Noize)
	}
	args = append(args, "--ip", ac.IPVersion)

	if v := safeVal(ac.DNS); v != "" {
		args = append(args, "--dns", v)
	}
	if v := safeVal(ac.ExitLoc); v != "" {
		args = append(args, "--exit-loc", strings.ToUpper(v))
		if ac.ExitLocSecs > 0 {
			args = append(args, "--exit-loc-secs", strconv.Itoa(ac.ExitLocSecs))
		}
	}

	if overMasque {
		sniList, err := NormalizeMasqueSNI(ac.MasqueSNI)
		if err != nil {
			return nil, err
		}
		if sniList != "" {
			args = append(args, "--masque-sni", sniList)
		}
		if overH2 {
			args = append(args, "--h2")
			if v := safeVal(ac.H2Peer); v != "" && !opts.ScanOnly {
				args = append(args, "--h2-peer", v)
			}
		} else {
			args = append(args, "--h3")
			if normHandshakeVia != "" && !opts.ScanOnly {
				args = append(args, "--handshake-via", normHandshakeVia)
			}
			if ac.Opener != "" && ac.Opener != "auto" {
				args = append(args, "--opener", ac.Opener)
			}
			if ac.NoQuicV2 && (ac.Opener == "" || ac.Opener == "auto") {
				args = append(args, "--no-quic-v2")
			}
		}
	}
	if ac.TLSVerify {
		args = append(args, "--tls-verify")
	}
	if ac.Insecure {
		args = append(args, "--insecure")
	}

	// Fragment, ECH, and TLS Fingerprint apply to MASQUE handshakes AND WARP API calls on every protocol.
	if ac.Fragment {
		args = append(args, "--fragment")
		if v := safeVal(ac.FragmentSize); v != "" {
			args = append(args, "--fragment-size", v)
		}
		if v := safeVal(ac.FragmentDelay); v != "" {
			args = append(args, "--fragment-delay", v)
		}
	}

	if ac.ECH {
		echVal := safeVal(ac.ECHConfig)
		if echVal == "" {
			echVal = "auto"
		}
		args = append(args, "--ech", echVal)
		if echVal == "auto" {
			echDNS := safeVal(ac.ECHDNS)
			if echDNS == "" {
				echDNS = DefaultECHDNS
			}
			echDomain := safeVal(ac.ECHDomain)
			if echDomain == "" {
				echDomain = DefaultECHDomain
			}
			args = append(args, "--ech-dns", echDNS, "--ech-domain", echDomain)
		}
	}

	if overMasque || (ac.Fingerprint != "" && ac.Fingerprint != "chrome") {
		args = append(args, FingerprintArgs(ac.Fingerprint)...)
	}

	// Endpoints (single-hop or two-hop)
	switch ac.Protocol {
	case "wg-over-masque":
		if !opts.ScanOnly {
			if v := safeVal(ac.OuterEndpoint); v != "" {
				args = append(args, "--peer", v)
			}
		}
		if v := safeVal(ac.InnerEndpoint); v != "" {
			args = append(args, "--gool-peer", v)
		}
	case "gool", "mim":
		prefix := "--wiw"
		if ac.Protocol == "mim" {
			prefix = "--mim"
		}
		var outer, inner string
		if !opts.ScanOnly {
			outer = safeVal(ac.OuterEndpoint)
			inner = safeVal(ac.InnerEndpoint)
		}
		if outer != "" {
			args = append(args, prefix+"-outer", outer)
		}
		if inner != "" {
			args = append(args, prefix+"-inner", inner)
		}
		if outer == "" && inner == "" {
			args = append(args, prefix+"-scan")
		}
	default: // masque or wg
		if !opts.ScanOnly && strings.TrimSpace(p.Address) != "" && p.Port > 0 {
			args = append(args, "--peer", net.JoinHostPort(strings.TrimSpace(p.Address), strconv.Itoa(p.Port)))
		}
	}

	// WireGuard specific options
	if ac.Protocol == "wg" || ac.Protocol == "gool" || ac.Protocol == "wg-over-masque" {
		if ac.Keepalive > 0 {
			args = append(args, "--keepalive", strconv.Itoa(ac.Keepalive))
		}
		if ac.NoProfileRetry {
			args = append(args, "--no-profile-retry")
		}
	}

	// Validation & reconnect tuning
	if ac.NoDataCheck {
		args = append(args, "--no-data-check")
	}
	if ac.ValidateSecs > 0 {
		args = append(args, "--validate-secs", strconv.Itoa(ac.ValidateSecs))
	}
	if ac.StartupSecs > 0 {
		args = append(args, "--startup-secs", strconv.Itoa(ac.StartupSecs))
	}
	if ac.ReconnectSecs > 0 {
		args = append(args, "--reconnect-secs", strconv.Itoa(ac.ReconnectSecs))
	}
	if v := safeVal(ac.Perf); v == "low" || v == "medium" || v == "high" {
		args = append(args, "--perf", v)
	}

	// Cloudflare Zero Trust
	if v := safeVal(ac.Team); v != "" {
		args = append(args, "--team", v)
		if id := safeVal(ac.AccessClientID); id != "" {
			args = append(args, "--access-id", id)
		}
		if sec := safeVal(ac.AccessClientSecret); sec != "" {
			args = append(args, "--access-secret", sec)
		}
		if tok := safeVal(ac.AccessToken); tok != "" {
			args = append(args, "--access-token", tok)
		}
		if ac.Gateway {
			args = append(args, "--gateway")
		}
	}

	// WARP API enrollment overrides
	if v := safeVal(ac.APIAddress); v != "" {
		args = append(args, "--api-address", v)
	}
	if v := safeVal(ac.APISNI); v != "" {
		args = append(args, "--api-sni", v)
	}
	if v := safeVal(ac.APIHost); v != "" {
		args = append(args, "--api-host", v)
	}

	// Quick reconnect
	quickReconnect := true
	if ac.QuickReconnect != nil {
		quickReconnect = *ac.QuickReconnect
	}
	if opts.ScanOnly || !quickReconnect {
		args = append(args, "--no-quick-reconnect")
	} else {
		args = append(args, "--quick-reconnect")
	}

	if v := normalizeRouteList(ac.RouteBlock); v != "" {
		args = append(args, "--route-block", v)
	}
	if v := normalizeRouteList(ac.RouteDirect); v != "" {
		args = append(args, "--route-direct", v)
	}

	// Upstream proxy or Linux TUN mark
	if opts.UpstreamURL != "" {
		args = append(args, "--upstream", opts.UpstreamURL)
	} else if opts.SOMark > 0 && runtime.GOOS == "linux" {
		args = append(args, "--mark", strconv.Itoa(opts.SOMark))
	}

	if !opts.ScanOnly && (ac.PsiphonMode == "chain" || ac.PsiphonMode == "reverse") {
		if ac.PsiphonMode == "chain" {
			psiBind := opts.PsiphonBindPort
			if psiBind <= 0 {
				psiBind = listenPort + 1
			}
			args = append(args, "--psiphon", "--psiphon-bind", fmt.Sprintf("127.0.0.1:%d", psiBind))
		} else {
			args = append(args, "--psiphon-reverse")
		}
		args = appendPsiphonFlags(args, ac, opts, true)
	} else if !opts.ScanOnly && NeedsPsiphon(ac) {
		args = appendPsiphonFlags(args, ac, opts, false)
	}

	args = append(args, "--log-level", logLevel)
	return args, nil
}

func appendPsiphonFlags(args []string, ac model.AetherProfileConfig, opts RunOptions, includeRegion bool) []string {
	if opts.PsiphonBinPath != "" {
		args = append(args, "--psiphon-bin", opts.PsiphonBinPath)
	}
	if opts.PsiphonStateDir != "" {
		args = append(args, "--psiphon-dir", opts.PsiphonStateDir)
	}
	if ac.Psiphon == nil {
		return args
	}
	pc := ac.Psiphon
	if includeRegion {
		if region := strings.ToUpper(strings.TrimSpace(pc.Region)); len(region) == 2 {
			args = append(args, "--psiphon-region", region)
		}
	}
	if mode := strings.ToLower(strings.TrimSpace(pc.Mode)); mode == "cdn" || mode == "direct" {
		args = append(args, "--psiphon-mode", mode)
	}
	if ips := strings.TrimSpace(pc.CDNIPs); ips != "" {
		args = append(args, "--psiphon-cdn-ips", ips)
	}
	if sni := strings.TrimSpace(pc.CDNSNI); sni != "" {
		args = append(args, "--psiphon-cdn-sni", sni)
	}
	if len(pc.CDNSets) > 0 {
		args = append(args, "--psiphon-cdn-sets", strings.Join(pc.CDNSets, ","))
	}
	if opts.PsiphonConfigPath != "" {
		args = append(args, "--psiphon-config", opts.PsiphonConfigPath)
	}
	if opts.PsiphonServerEntriesPath != "" {
		args = append(args, "--psiphon-server-entries", opts.PsiphonServerEntriesPath)
	}
	return args
}

// FormatCommand renders a human-readable shell command preview for an Aether argument list.
func FormatCommand(args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, "aether")
	for _, a := range args {
		if strings.ContainsAny(a, " \t\"'!") {
			parts = append(parts, strconv.Quote(a))
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

// SplitShellArgs tokenizes a shell-style flag string safely without invoking a shell.
func SplitShellArgs(input string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false

	for _, r := range input {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
			hasToken = true
		case r == '\\' && !inSingle:
			escaped = true
		case r == '\'' && !inDouble:
			inSingle = !inSingle
			hasToken = true
		case r == '"' && !inSingle:
			inDouble = !inDouble
			hasToken = true
		case (r == ' ' || r == '\t' || r == '\n' || r == '\r') && !inSingle && !inDouble:
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteRune(r)
			hasToken = true
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func safeVal(s string) string {
	t := strings.TrimSpace(s)
	if t == "" || strings.HasPrefix(t, "-") {
		return ""
	}
	return t
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

func mapLogLevel(appLevel string) string {
	switch strings.ToLower(strings.TrimSpace(appLevel)) {
	case "debug", "trace":
		return "debug"
	case "info":
		return "info"
	case "warning", "warn":
		return "warn"
	case "error", "none":
		return "error"
	default:
		return "info"
	}
}
