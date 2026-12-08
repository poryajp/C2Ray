package hysteria

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"c2ray/internal/model"
)

// DefaultListenPort is the default loopback SOCKS5 port used by Hysteria in Bridge mode.
const DefaultListenPort = 1829

// RunOptions controls how a Hysteria 2 client YAML config is generated and launched.
type RunOptions struct {
	Mode             string // "bridge" (default) or "standalone"
	ListenPort       int
	Inbounds         model.InboundSettings
	CoreSettings     model.CoreSettings
	HysteriaDir      string
	SOMark           int
	LogLevel         string
	MaterializeCerts bool
}

// ResolveServerString formats the remote server target (including port hopping or realm:// override).
func ResolveServerString(p model.Profile) string {
	if p.Settings.Hysteria != nil {
		if ov := strings.TrimSpace(p.Settings.Hysteria.ServerOverride); ov != "" {
			return ov
		}
	}
	host := strings.TrimSpace(p.Address)
	if host == "" {
		return ""
	}
	port := p.Port
	if port <= 0 {
		port = 443
	}
	hop := strings.TrimSpace(p.Settings.HyUDPHopPorts)
	formattedHost := host
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		formattedHost = "[" + host + "]"
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		formattedHost = "[" + host + "]"
	}
	if hop != "" {
		return formattedHost + ":" + hop
	}
	return formattedHost + ":" + strconv.Itoa(port)
}

func isPortHoppingServer(server string) bool {
	s := strings.TrimSpace(server)
	if s == "" || strings.Contains(s, "://") {
		return false
	}
	_, portSpec, err := net.SplitHostPort(s)
	if err != nil {
		// Fallback for unbracketed or comma-separated specs
		idx := strings.LastIndex(s, ":")
		if idx < 0 {
			return false
		}
		portSpec = s[idx+1:]
	}
	return strings.Contains(portSpec, ",") || strings.Contains(portSpec, "-")
}

// MaterializeCerts writes inline PEM certificates to disk under <hysteriaDir>/certs/ and returns absolute paths.
func MaterializeCerts(p model.Profile, hysteriaDir string, writeFiles bool) (caPath, certPath, keyPath string, err error) {
	hc := p.Settings.Hysteria
	if hc == nil {
		return "", "", "", nil
	}

	absBase := hysteriaDir
	if absBase != "" {
		if a, absErr := filepath.Abs(absBase); absErr == nil {
			absBase = a
		}
	}

	resolveFile := func(rawPath, pemContent, suffix string) (string, error) {
		if strings.TrimSpace(pemContent) != "" {
			if absBase == "" {
				return "", errors.New("hysteria directory is required to materialize PEM certificates")
			}
			certsDir := filepath.Join(absBase, "certs")
			idTag := strconv.FormatInt(p.ID, 10)
			if p.ID <= 0 {
				idTag = "preview"
			}
			dest := filepath.Join(certsDir, fmt.Sprintf("profile-%s-%s.pem", idTag, suffix))
			if writeFiles {
				if err := os.MkdirAll(certsDir, 0o700); err != nil {
					return "", err
				}
				if err := os.WriteFile(dest, []byte(strings.TrimSpace(pemContent)+"\n"), 0o600); err != nil {
					return "", err
				}
			}
			return dest, nil
		}
		trimmed := strings.TrimSpace(rawPath)
		if trimmed == "" {
			return "", nil
		}
		if !filepath.IsAbs(trimmed) && absBase != "" {
			trimmed = filepath.Join(absBase, trimmed)
		}
		if abs, absErr := filepath.Abs(trimmed); absErr == nil {
			return abs, nil
		}
		return trimmed, nil
	}

	if caPath, err = resolveFile(hc.CAPath, hc.CAPEM, "ca"); err != nil {
		return "", "", "", err
	}
	if certPath, err = resolveFile(hc.ClientCertPath, hc.ClientCertPEM, "client-cert"); err != nil {
		return "", "", "", err
	}
	if keyPath, err = resolveFile(hc.ClientKeyPath, hc.ClientKeyPEM, "client-key"); err != nil {
		return "", "", "", err
	}
	return caPath, certPath, keyPath, nil
}

func normalizeDurationStr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return strconv.Itoa(n) + "s"
	}
	return s
}

func yamlQuote(s string) string {
	return strconv.Quote(s)
}

// BuildYAML generates a complete Hysteria v2.14.0 client YAML configuration and returns any non-fatal warnings.
func BuildYAML(p model.Profile, opts RunOptions) (string, []string, error) {
	var warnings []string
	var hc model.HysteriaProfileConfig
	if p.Settings.Hysteria != nil {
		hc = *p.Settings.Hysteria
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(hc.RunMode))
	}
	if mode != "standalone" {
		mode = "bridge"
	}

	if hc.UseCustomYAML {
		raw := strings.TrimSpace(hc.CustomYAML)
		if raw == "" {
			return "", nil, errors.New("custom YAML override is enabled but empty")
		}
		if mode == "bridge" && !strings.Contains(raw, "socks5:") {
			warnings = append(warnings, "Custom YAML does not define a socks5 listener; Bridge mode requires socks5 on 127.0.0.1:"+strconv.Itoa(maxInt(opts.ListenPort, DefaultListenPort)))
		}
		return raw + "\n", warnings, nil
	}

	serverStr := ResolveServerString(p)
	if serverStr == "" {
		return "", nil, errors.New("server address is required")
	}

	caPath, certPath, keyPath, err := MaterializeCerts(p, opts.HysteriaDir, opts.MaterializeCerts)
	if err != nil {
		return "", nil, err
	}

	// Validate UDP hop intervals
	hopInterval := normalizeDurationStr(p.Settings.HyUDPHopInterval)
	minHop := normalizeDurationStr(hc.MinHopInterval)
	maxHop := normalizeDurationStr(hc.MaxHopInterval)
	if hopInterval != "" && (minHop != "" || maxHop != "") {
		return "", nil, errors.New("hopInterval cannot be used together with minHopInterval or maxHopInterval")
	}
	if (minHop != "" && maxHop == "") || (minHop == "" && maxHop != "") {
		return "", nil, errors.New("minHopInterval and maxHopInterval must both be set")
	}

	// Validate Mimic + Port Hopping conflict
	if hc.Mimic != nil && hc.Mimic.Enabled && isPortHoppingServer(serverStr) {
		return "", nil, errors.New("mimic cannot be used together with port hopping")
	}

	var b strings.Builder
	b.WriteString("server: " + yamlQuote(serverStr) + "\n")
	if p.Settings.Password != "" {
		b.WriteString("auth: " + yamlQuote(p.Settings.Password) + "\n")
	} else if p.Settings.Username != "" {
		b.WriteString("auth: " + yamlQuote(p.Settings.Username) + "\n")
	}

	// Realm (P2P NAT Traversal)
	if hc.Realm != nil {
		rc := hc.Realm
		hasRealm := len(rc.STUNServers) > 0 ||
			strings.TrimSpace(rc.STUNTimeout) != "" ||
			strings.TrimSpace(rc.PunchTimeout) != "" ||
			rc.Insecure ||
			strings.TrimSpace(rc.IPMode) != "" ||
			rc.PortMappingEnabled
		if hasRealm {
			b.WriteString("\nrealm:\n")
			if len(rc.STUNServers) > 0 {
				b.WriteString("  stunServers:\n")
				for _, s := range rc.STUNServers {
					if st := strings.TrimSpace(s); st != "" {
						b.WriteString("    - " + yamlQuote(st) + "\n")
					}
				}
			}
			if v := normalizeDurationStr(rc.STUNTimeout); v != "" {
				b.WriteString("  stunTimeout: " + yamlQuote(v) + "\n")
			}
			if v := normalizeDurationStr(rc.PunchTimeout); v != "" {
				b.WriteString("  punchTimeout: " + yamlQuote(v) + "\n")
			}
			if rc.Insecure {
				b.WriteString("  insecure: true\n")
			}
			if v := strings.ToLower(strings.TrimSpace(rc.IPMode)); v != "" {
				b.WriteString("  ipMode: " + yamlQuote(v) + "\n")
			}
			if rc.PortMappingEnabled {
				b.WriteString("  portMapping:\n")
				b.WriteString("    enabled: true\n")
				if v := normalizeDurationStr(rc.PortMappingTimeout); v != "" {
					b.WriteString("    timeout: " + yamlQuote(v) + "\n")
				}
				if v := normalizeDurationStr(rc.PortMappingLifetime); v != "" {
					b.WriteString("    lifetime: " + yamlQuote(v) + "\n")
				}
			}
		}
	}

	// Transport
	if hopInterval != "" || (minHop != "" && maxHop != "") {
		b.WriteString("\ntransport:\n")
		b.WriteString("  type: udp\n")
		b.WriteString("  udp:\n")
		if hopInterval != "" {
			b.WriteString("    hopInterval: " + yamlQuote(hopInterval) + "\n")
		} else {
			b.WriteString("    minHopInterval: " + yamlQuote(minHop) + "\n")
			b.WriteString("    maxHopInterval: " + yamlQuote(maxHop) + "\n")
		}
	}

	// Obfuscation
	obfsType := strings.ToLower(strings.TrimSpace(p.Settings.Obfs))
	switch obfsType {
	case "salamander":
		b.WriteString("\nobfs:\n")
		b.WriteString("  type: salamander\n")
		b.WriteString("  salamander:\n")
		b.WriteString("    password: " + yamlQuote(p.Settings.ObfsPassword) + "\n")
	case "gecko":
		b.WriteString("\nobfs:\n")
		b.WriteString("  type: gecko\n")
		b.WriteString("  gecko:\n")
		b.WriteString("    password: " + yamlQuote(p.Settings.ObfsPassword) + "\n")
		if hc.GeckoMinPacketSize > 0 {
			b.WriteString(fmt.Sprintf("    minPacketSize: %d\n", hc.GeckoMinPacketSize))
		}
		if hc.GeckoMaxPacketSize > 0 {
			b.WriteString(fmt.Sprintf("    maxPacketSize: %d\n", hc.GeckoMaxPacketSize))
		}
	}

	// TLS
	sni := strings.TrimSpace(p.Settings.SNI)
	pin := strings.TrimSpace(p.Settings.PinnedPeerCertSha256)
	ech := strings.TrimSpace(p.Settings.ECHConfigList)
	if sni != "" || p.Settings.AllowInsecure || pin != "" || caPath != "" || (certPath != "" && keyPath != "") || ech != "" {
		b.WriteString("\ntls:\n")
		if sni != "" {
			b.WriteString("  sni: " + yamlQuote(sni) + "\n")
		}
		if p.Settings.AllowInsecure {
			b.WriteString("  insecure: true\n")
		}
		if pin != "" {
			b.WriteString("  pinSHA256: " + yamlQuote(pin) + "\n")
		}
		if caPath != "" {
			b.WriteString("  ca: " + yamlQuote(caPath) + "\n")
		}
		if certPath != "" && keyPath != "" {
			b.WriteString("  clientCertificate: " + yamlQuote(certPath) + "\n")
			b.WriteString("  clientKey: " + yamlQuote(keyPath) + "\n")
		} else if certPath != "" || keyPath != "" {
			warnings = append(warnings, "mTLS requires both clientCertificate and clientKey; partial certificate ignored")
		}
		if ech != "" {
			b.WriteString("  ech: " + yamlQuote(ech) + "\n")
		}
	}

	// QUIC
	maxIdle := normalizeDurationStr(hc.MaxIdleTimeoutStr)
	if maxIdle == "" && p.Settings.HyMaxIdleTimeout >= 4 {
		maxIdle = strconv.Itoa(p.Settings.HyMaxIdleTimeout) + "s"
	}
	keepAlive := normalizeDurationStr(hc.KeepAlivePeriodStr)
	if keepAlive == "" && p.Settings.HyKeepAlivePeriod >= 2 {
		keepAlive = strconv.Itoa(p.Settings.HyKeepAlivePeriod) + "s"
	}
	fwmark := hc.FirewallMark
	if fwmark == 0 && opts.SOMark > 0 && runtime.GOOS == "linux" {
		fwmark = uint32(opts.SOMark)
	}
	hasSockopts := strings.TrimSpace(hc.BindInterface) != "" || fwmark > 0 || strings.TrimSpace(hc.FdControlUnixSocket) != ""
	hasQUIC := hc.InitStreamReceiveWindow > 0 ||
		hc.MaxStreamReceiveWindow > 0 ||
		hc.InitConnReceiveWindow > 0 ||
		hc.MaxConnReceiveWindow > 0 ||
		maxIdle != "" ||
		keepAlive != "" ||
		p.Settings.HyDisablePMTU ||
		hc.DisableChromeParrot ||
		hasSockopts
	if hasQUIC {
		b.WriteString("\nquic:\n")
		if hc.InitStreamReceiveWindow > 0 {
			b.WriteString(fmt.Sprintf("  initStreamReceiveWindow: %d\n", hc.InitStreamReceiveWindow))
		}
		if hc.MaxStreamReceiveWindow > 0 {
			b.WriteString(fmt.Sprintf("  maxStreamReceiveWindow: %d\n", hc.MaxStreamReceiveWindow))
		}
		if hc.InitConnReceiveWindow > 0 {
			b.WriteString(fmt.Sprintf("  initConnReceiveWindow: %d\n", hc.InitConnReceiveWindow))
		}
		if hc.MaxConnReceiveWindow > 0 {
			b.WriteString(fmt.Sprintf("  maxConnReceiveWindow: %d\n", hc.MaxConnReceiveWindow))
		}
		if maxIdle != "" {
			b.WriteString("  maxIdleTimeout: " + yamlQuote(maxIdle) + "\n")
		}
		if keepAlive != "" {
			b.WriteString("  keepAlivePeriod: " + yamlQuote(keepAlive) + "\n")
		}
		if p.Settings.HyDisablePMTU {
			b.WriteString("  disablePathMTUDiscovery: true\n")
		}
		if hc.DisableChromeParrot {
			b.WriteString("  disableChromeParrot: true\n")
		}
		if hasSockopts {
			b.WriteString("  sockopts:\n")
			if v := strings.TrimSpace(hc.BindInterface); v != "" {
				b.WriteString("    bindInterface: " + yamlQuote(v) + "\n")
			}
			if fwmark > 0 {
				b.WriteString(fmt.Sprintf("    fwmark: %d\n", fwmark))
			}
			if v := strings.TrimSpace(hc.FdControlUnixSocket); v != "" {
				b.WriteString("    fdControlUnixSocket: " + yamlQuote(v) + "\n")
			}
		}
	}

	// Mimic
	if hc.Mimic != nil && hc.Mimic.Enabled {
		b.WriteString("\nmimic:\n")
		b.WriteString("  enabled: true\n")
		if v := strings.TrimSpace(hc.Mimic.Interface); v != "" {
			b.WriteString("  interface: " + yamlQuote(v) + "\n")
		}
		if v := strings.TrimSpace(hc.Mimic.XDPMode); v != "" {
			b.WriteString("  xdpMode: " + yamlQuote(v) + "\n")
		}
		if v := strings.TrimSpace(hc.Mimic.Path); v != "" {
			b.WriteString("  path: " + yamlQuote(v) + "\n")
		}
		if len(hc.Mimic.ExtraArgs) > 0 {
			b.WriteString("  extraArgs:\n")
			for _, a := range hc.Mimic.ExtraArgs {
				if trimmed := strings.TrimSpace(a); trimmed != "" {
					b.WriteString("    - " + yamlQuote(trimmed) + "\n")
				}
			}
		}
	}

	// Congestion: Hysteria v2.14 clientConfig.congestion.type only accepts "bbr" or "reno" (Brutal is enabled via bandwidth.up/down).
	rawCong := strings.ToLower(strings.TrimSpace(p.Settings.HyCongestion))
	congType := ""
	switch rawCong {
	case "bbr":
		congType = "bbr"
	case "reno":
		congType = "reno"
	}
	bbrProfile := strings.ToLower(strings.TrimSpace(hc.BBRProfile))
	if congType != "" || bbrProfile != "" {
		if congType == "" {
			congType = "bbr"
		}
		b.WriteString("\ncongestion:\n")
		b.WriteString("  type: " + yamlQuote(congType) + "\n")
		if congType == "bbr" && bbrProfile != "" {
			b.WriteString("  bbrProfile: " + yamlQuote(bbrProfile) + "\n")
		}
	}

	// Bandwidth
	bwUp := strings.TrimSpace(hc.BandwidthUp)
	if bwUp == "" && p.Settings.UpMbps > 0 {
		bwUp = strconv.Itoa(p.Settings.UpMbps) + " mbps"
	}
	bwDown := strings.TrimSpace(hc.BandwidthDown)
	if bwDown == "" && p.Settings.DownMbps > 0 {
		bwDown = strconv.Itoa(p.Settings.DownMbps) + " mbps"
	}
	if congType == "" {
		if bwUp == "" && opts.CoreSettings.HysteriaUpMbps > 0 {
			bwUp = strconv.Itoa(opts.CoreSettings.HysteriaUpMbps) + " mbps"
		}
		if bwDown == "" && opts.CoreSettings.HysteriaDownMbps > 0 {
			bwDown = strconv.Itoa(opts.CoreSettings.HysteriaDownMbps) + " mbps"
		}
	}
	if bwUp != "" || bwDown != "" || hc.DisableLossCompensation {
		b.WriteString("\nbandwidth:\n")
		if bwUp != "" {
			b.WriteString("  up: " + yamlQuote(bwUp) + "\n")
		}
		if bwDown != "" {
			b.WriteString("  down: " + yamlQuote(bwDown) + "\n")
		}
		if hc.DisableLossCompensation {
			b.WriteString("  disableLossCompensation: true\n")
		}
	}

	if hc.FastOpen {
		b.WriteString("\nfastOpen: true\n")
	}
	if hc.Lazy {
		b.WriteString("lazy: true\n")
	}

	// Local listeners & Standalone modes
	if mode == "bridge" {
		port := opts.ListenPort
		if port <= 0 {
			port = DefaultListenPort
		}
		b.WriteString("\nsocks5:\n")
		b.WriteString(fmt.Sprintf("  listen: %s\n", yamlQuote(fmt.Sprintf("127.0.0.1:%d", port))))
		b.WriteString("  disableUDP: false\n")

		if len(hc.TCPForwarding) > 0 || len(hc.UDPForwarding) > 0 ||
			strings.TrimSpace(hc.TCPTProxyListen) != "" || strings.TrimSpace(hc.UDPTProxyListen) != "" ||
			strings.TrimSpace(hc.TCPRedirectListen) != "" || (hc.TUN != nil && hc.TUN.Enabled) {
			warnings = append(warnings, "Hysteria forwarding/TProxy/TUN modes are only emitted in Standalone mode")
		}
	} else {
		listenIP := "127.0.0.1"
		if opts.Inbounds.AllowLAN {
			listenIP = "0.0.0.0"
		}
		socksPort := opts.Inbounds.SocksPort
		if socksPort <= 0 {
			socksPort = 1088
		}
		httpPort := opts.Inbounds.HTTPPort
		if httpPort <= 0 {
			httpPort = 1089
		}

		b.WriteString("\nsocks5:\n")
		b.WriteString(fmt.Sprintf("  listen: %s\n", yamlQuote(fmt.Sprintf("%s:%d", listenIP, socksPort))))
		if opts.Inbounds.SocksAuth && opts.Inbounds.SocksUsername != "" {
			b.WriteString("  username: " + yamlQuote(opts.Inbounds.SocksUsername) + "\n")
			b.WriteString("  password: " + yamlQuote(opts.Inbounds.SocksPassword) + "\n")
		}
		if !opts.Inbounds.SocksUDP || hc.Socks5DisableUDP {
			b.WriteString("  disableUDP: true\n")
		}

		b.WriteString("\nhttp:\n")
		b.WriteString(fmt.Sprintf("  listen: %s\n", yamlQuote(fmt.Sprintf("%s:%d", listenIP, httpPort))))
		if opts.Inbounds.SocksAuth && opts.Inbounds.SocksUsername != "" {
			b.WriteString("  username: " + yamlQuote(opts.Inbounds.SocksUsername) + "\n")
			b.WriteString("  password: " + yamlQuote(opts.Inbounds.SocksPassword) + "\n")
		}
		if r := strings.TrimSpace(hc.HTTPRealm); r != "" {
			b.WriteString("  realm: " + yamlQuote(r) + "\n")
		}

		if len(hc.TCPForwarding) > 0 {
			b.WriteString("\ntcpForwarding:\n")
			for _, f := range hc.TCPForwarding {
				if strings.TrimSpace(f.Listen) == "" || strings.TrimSpace(f.Remote) == "" {
					continue
				}
				b.WriteString("  - listen: " + yamlQuote(strings.TrimSpace(f.Listen)) + "\n")
				b.WriteString("    remote: " + yamlQuote(strings.TrimSpace(f.Remote)) + "\n")
			}
		}

		if len(hc.UDPForwarding) > 0 {
			b.WriteString("\nudpForwarding:\n")
			for _, f := range hc.UDPForwarding {
				if strings.TrimSpace(f.Listen) == "" || strings.TrimSpace(f.Remote) == "" {
					continue
				}
				b.WriteString("  - listen: " + yamlQuote(strings.TrimSpace(f.Listen)) + "\n")
				b.WriteString("    remote: " + yamlQuote(strings.TrimSpace(f.Remote)) + "\n")
				if t := normalizeDurationStr(f.Timeout); t != "" {
					b.WriteString("    timeout: " + yamlQuote(t) + "\n")
				}
			}
		}

		if v := strings.TrimSpace(hc.TCPTProxyListen); v != "" {
			b.WriteString("\ntcpTProxy:\n")
			b.WriteString("  listen: " + yamlQuote(v) + "\n")
		}
		if v := strings.TrimSpace(hc.UDPTProxyListen); v != "" {
			b.WriteString("\nudpTProxy:\n")
			b.WriteString("  listen: " + yamlQuote(v) + "\n")
			if t := normalizeDurationStr(hc.UDPTProxyTimeout); t != "" {
				b.WriteString("  timeout: " + yamlQuote(t) + "\n")
			}
		}
		if v := strings.TrimSpace(hc.TCPRedirectListen); v != "" {
			b.WriteString("\ntcpRedirect:\n")
			b.WriteString("  listen: " + yamlQuote(v) + "\n")
		}

		if hc.TUN != nil && hc.TUN.Enabled {
			tc := hc.TUN
			ifName := strings.TrimSpace(tc.Name)
			if ifName == "" {
				ifName = "hytun"
			}
			b.WriteString("\ntun:\n")
			b.WriteString("  name: " + yamlQuote(ifName) + "\n")
			if tc.MTU > 0 {
				b.WriteString(fmt.Sprintf("  mtu: %d\n", tc.MTU))
			}
			if t := normalizeDurationStr(tc.Timeout); t != "" {
				b.WriteString("  timeout: " + yamlQuote(t) + "\n")
			}
			if strings.TrimSpace(tc.IPv4) != "" || strings.TrimSpace(tc.IPv6) != "" {
				b.WriteString("  address:\n")
				if v := strings.TrimSpace(tc.IPv4); v != "" {
					b.WriteString("    ipv4: " + yamlQuote(v) + "\n")
				}
				if v := strings.TrimSpace(tc.IPv6); v != "" {
					b.WriteString("    ipv6: " + yamlQuote(v) + "\n")
				}
			}
			if len(tc.RouteIPv4) > 0 || len(tc.RouteIPv6) > 0 || len(tc.RouteIPv4Exclude) > 0 || len(tc.RouteIPv6Exclude) > 0 {
				b.WriteString("  route:\n")
				writeStringList := func(key string, items []string) {
					if len(items) == 0 {
						return
					}
					b.WriteString("    " + key + ":\n")
					for _, item := range items {
						if trimmed := strings.TrimSpace(item); trimmed != "" {
							b.WriteString("      - " + yamlQuote(trimmed) + "\n")
						}
					}
				}
				writeStringList("ipv4", tc.RouteIPv4)
				writeStringList("ipv6", tc.RouteIPv6)
				writeStringList("ipv4Exclude", tc.RouteIPv4Exclude)
				writeStringList("ipv6Exclude", tc.RouteIPv6Exclude)
			}
		}
	}

	return b.String(), warnings, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
