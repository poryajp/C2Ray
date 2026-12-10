package firefoxvpn

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"c2ray/internal/model"
)

const (
	// ConfigSchemaVersion matches arman-vpn-core's config.CurrentVersion.
	ConfigSchemaVersion = 2
	// DefaultListenPort is the loopback SOCKS5 bridge port for arman-vpn-core.
	DefaultListenPort = 1849
	// DefaultAPIPortOffset places the internal control API on ListenPort + 1 (1850 by default).
	DefaultAPIPortOffset = 1
	// DefaultGuardianEndpoint is Mozilla's official Guardian API base URL.
	DefaultGuardianEndpoint = "https://vpn.mozilla.org"
	// DefaultGeoSiteURL is the HTTPS rules URL required by arman-vpn-core config v2 validation.
	DefaultGeoSiteURL = "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite.dat"
	// DefaultGeoIPURL is the HTTPS geoip URL required by arman-vpn-core config v2 validation.
	DefaultGeoIPURL = "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip.dat"
)

// DefaultDNSServers matches arman-vpn-core's default DoH servers.
var DefaultDNSServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
}

// AccountRef places one stored Firefox account in the priority rotation order.
type AccountRef struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

// DaemonConfig mirrors arman-vpn-core's config.json schema (version 2).
type DaemonConfig struct {
	Version     int               `json:"version"`
	Proxy       ProxyConfig       `json:"proxy"`
	Accounts    AccountsConfig    `json:"accounts"`
	Dashboard   DashboardConfig   `json:"dashboard"`
	Network     NetworkConfig     `json:"network"`
	DNS         DNSConfig         `json:"dns"`
	Routing     RoutingConfig     `json:"routing"`
	SystemProxy SystemProxyConfig `json:"system_proxy"`
	Tun         TunConfig         `json:"tun"`
	Logging     LoggingConfig     `json:"logging"`
}

type ProxyConfig struct {
	Listen              string `json:"listen"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	Country             string `json:"country"`
	Server              string `json:"server"`
	Transport           string `json:"transport"`
	IPVersion           string `json:"ip_version,omitempty"`
	UpstreamConnections int    `json:"upstream_connections"`
	MaxConnections      int    `json:"max_connections"`
	IdleSleep           string `json:"idle_sleep"`
}

type AccountsConfig struct {
	SwitchThresholdPercent float64      `json:"switch_threshold_percent"`
	Order                  []AccountRef `json:"order"`
}

type DashboardConfig struct {
	Enabled      bool   `json:"enabled"`
	Listen       string `json:"listen"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
}

type NetworkConfig struct {
	APIRelay              string `json:"api_relay"`
	APIRelayEnabled       bool   `json:"api_relay_enabled"`
	SharedRelayEnabled    bool   `json:"shared_relay_enabled"`
	APIRelayECH           string `json:"api_relay_ech"`
	APIRelayECHConfig     string `json:"api_relay_ech_config"`
	GuardianEndpoint      string `json:"guardian_endpoint"`
	HelloSplit            string `json:"hello_split"`
	Edge                  string `json:"edge,omitempty"`
	WarpEnabled           bool   `json:"warp_enabled"`
	WarpOnly              bool   `json:"warp_only,omitempty"`
	WarpAlways            bool   `json:"warp_always,omitempty"`
	UpstreamProxyEnabled  bool   `json:"upstream_proxy_enabled"`
	UpstreamProxyType     string `json:"upstream_proxy_type,omitempty"`
	UpstreamProxy         string `json:"upstream_proxy"`
	UpstreamProxyUsername string `json:"upstream_proxy_username"`
	UpstreamProxyPassword string `json:"upstream_proxy_password"`
}

type DNSConfig struct {
	Servers          []string `json:"servers"`
	FallbackToSystem bool     `json:"fallback_to_system"`
}

type RoutingConfig struct {
	Enabled        bool     `json:"enabled"`
	Region         string   `json:"region"`
	Direct         []string `json:"direct"`
	Block          []string `json:"block"`
	Warp           []string `json:"warp"`
	ResolveDomains bool     `json:"resolve_domains"`
	GeoSiteURL     string   `json:"geosite_url"`
	GeoIPURL       string   `json:"geoip_url"`
	UpdateInterval string   `json:"update_interval"`
}

type SystemProxyConfig struct {
	Mode string `json:"mode"`
}

type TunConfig struct {
	Programs []any `json:"programs"`
}

type LoggingConfig struct {
	Verbose bool `json:"verbose"`
}

// RunOptions holds runtime bridge parameters passed when launching or configuring arman-vpn-core.
type RunOptions struct {
	ListenPort  int
	APIPort     int
	UpstreamURL string
	VerboseLog  bool
}

func boolPtr(v bool) *bool { return &v }

// NormalizeConfig returns a sanitized FirefoxVPNProfileConfig with safe defaults applied.
func NormalizeConfig(p model.Profile) model.FirefoxVPNProfileConfig {
	var out model.FirefoxVPNProfileConfig
	if p.Settings.FirefoxVPN != nil {
		out = *p.Settings.FirefoxVPN
	}

	mode := strings.ToLower(strings.TrimSpace(out.SelectionMode))
	switch mode {
	case "fastest", "recommended", "country", "server":
	default:
		switch {
		case strings.TrimSpace(out.Server) != "":
			mode = "server"
		case strings.TrimSpace(out.Country) != "":
			if strings.EqualFold(strings.TrimSpace(out.Country), "fastest") {
				mode = "fastest"
			} else if strings.EqualFold(strings.TrimSpace(out.Country), "rec") || strings.EqualFold(strings.TrimSpace(out.Country), "recommended") {
				mode = "recommended"
			} else {
				mode = "country"
			}
		default:
			mode = "fastest"
		}
	}
	out.SelectionMode = mode
	out.Country = strings.ToUpper(strings.TrimSpace(out.Country))
	out.Server = strings.TrimSpace(out.Server)
	out.AccountID = strings.TrimSpace(out.AccountID)

	if out.SwitchThresholdPercent < 50 || out.SwitchThresholdPercent > 100 {
		out.SwitchThresholdPercent = 95
	}

	tr := strings.ToLower(strings.TrimSpace(out.Transport))
	switch tr {
	case "h1", "h2", "h3":
	default:
		tr = "h2"
	}
	out.Transport = tr

	ipv := strings.ToLower(strings.TrimSpace(out.IPVersion))
	switch ipv {
	case "auto", "dual", "ipv4", "ipv6", "ipv6_first":
	default:
		ipv = "auto"
	}
	out.IPVersion = ipv

	if out.UpstreamConnections < 1 {
		out.UpstreamConnections = 1
	} else if out.UpstreamConnections > 8 {
		out.UpstreamConnections = 8
	}
	if out.MaxConnections < 0 {
		out.MaxConnections = 256
	} else if out.MaxConnections == 0 && (p.Settings.FirefoxVPN == nil || p.Settings.FirefoxVPN.MaxConnections == 0) {
		// Default 256 unless explicitly configured; we keep 256 as safe default when unset.
		if p.Settings.FirefoxVPN == nil {
			out.MaxConnections = 256
		}
	}

	idle := strings.TrimSpace(out.IdleSleep)
	if idle == "" {
		idle = "15m"
	} else if d, err := time.ParseDuration(idle); err != nil || (d != 0 && d < time.Minute) {
		idle = "15m"
	}
	out.IdleSleep = idle

	split := strings.ToLower(strings.TrimSpace(out.HelloSplit))
	switch split {
	case "auto", "off", "sni", "first-byte", "record":
	default:
		split = "auto"
	}
	out.HelloSplit = split

	if out.SharedRelayEnabled == nil {
		out.SharedRelayEnabled = boolPtr(true)
	}
	out.APIRelay = strings.TrimSpace(out.APIRelay)

	ech := strings.ToLower(strings.TrimSpace(out.APIRelayECH))
	switch ech {
	case "on", "require", "off":
	default:
		ech = "on"
	}
	out.APIRelayECH = ech
	out.APIRelayECHConfig = strings.TrimSpace(out.APIRelayECHConfig)

	if out.WarpEnabled == nil {
		out.WarpEnabled = boolPtr(true)
	}
	if out.DNSFallbackToSystem == nil {
		out.DNSFallbackToSystem = boolPtr(true)
	}

	cleanedDNS := make([]string, 0, len(out.DNSServers))
	for _, s := range out.DNSServers {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			cleanedDNS = append(cleanedDNS, trimmed)
		}
	}
	out.DNSServers = cleanedDNS
	return out
}

// DefaultDaemonConfig returns a clean bridge-only config.json baseline for arman-vpn-core.
func DefaultDaemonConfig(listenPort, apiPort int) DaemonConfig {
	if listenPort <= 0 {
		listenPort = DefaultListenPort
	}
	if apiPort <= 0 {
		apiPort = listenPort + DefaultAPIPortOffset
	}
	return DaemonConfig{
		Version: ConfigSchemaVersion,
		Proxy: ProxyConfig{
			Listen:              fmt.Sprintf("127.0.0.1:%d", listenPort),
			Transport:           "h2",
			IPVersion:           "auto",
			UpstreamConnections: 1,
			MaxConnections:      256,
			IdleSleep:           "15m",
		},
		Accounts: AccountsConfig{
			SwitchThresholdPercent: 95,
			Order:                  []AccountRef{},
		},
		Dashboard: DashboardConfig{
			Enabled: true,
			Listen:  fmt.Sprintf("127.0.0.1:%d", apiPort),
		},
		Network: NetworkConfig{
			APIRelayEnabled:    true,
			SharedRelayEnabled: true,
			APIRelayECH:        "on",
			GuardianEndpoint:   DefaultGuardianEndpoint,
			HelloSplit:         "auto",
			WarpEnabled:        true,
		},
		DNS: DNSConfig{
			Servers:          append([]string(nil), DefaultDNSServers...),
			FallbackToSystem: true,
		},
		Routing: RoutingConfig{
			Enabled:        false,
			Region:         "ir",
			Direct:         []string{},
			Block:          []string{},
			Warp:           []string{},
			ResolveDomains: false,
			GeoSiteURL:     DefaultGeoSiteURL,
			GeoIPURL:       DefaultGeoIPURL,
			UpdateInterval: "240h0m0s",
		},
		SystemProxy: SystemProxyConfig{
			Mode: "clear",
		},
		Tun: TunConfig{
			Programs: []any{},
		},
	}
}

// BuildDaemonConfig constructs the Bridge-only config.json for arman-vpn-core from profile p,
// preserving account rotation state and dashboard credentials from existing when provided.
func BuildDaemonConfig(existing *DaemonConfig, p model.Profile, opts RunOptions) (DaemonConfig, []string) {
	listenPort := opts.ListenPort
	if listenPort <= 0 {
		listenPort = DefaultListenPort
	}
	apiPort := opts.APIPort
	if apiPort <= 0 {
		apiPort = listenPort + DefaultAPIPortOffset
	}

	cfg := DefaultDaemonConfig(listenPort, apiPort)
	if existing != nil {
		if len(existing.Accounts.Order) > 0 {
			cfg.Accounts.Order = append([]AccountRef(nil), existing.Accounts.Order...)
		}
		if existing.Accounts.SwitchThresholdPercent >= 50 && existing.Accounts.SwitchThresholdPercent <= 100 {
			cfg.Accounts.SwitchThresholdPercent = existing.Accounts.SwitchThresholdPercent
		}
		cfg.Dashboard.Username = existing.Dashboard.Username
		cfg.Dashboard.PasswordHash = existing.Dashboard.PasswordHash
		if strings.TrimSpace(existing.Network.GuardianEndpoint) != "" {
			cfg.Network.GuardianEndpoint = strings.TrimSpace(existing.Network.GuardianEndpoint)
		}
		if strings.TrimSpace(existing.Network.Edge) != "" {
			cfg.Network.Edge = strings.TrimSpace(existing.Network.Edge)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(existing.Routing.GeoSiteURL)), "https://") {
			cfg.Routing.GeoSiteURL = strings.TrimSpace(existing.Routing.GeoSiteURL)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(existing.Routing.GeoIPURL)), "https://") {
			cfg.Routing.GeoIPURL = strings.TrimSpace(existing.Routing.GeoIPURL)
		}
	}

	fc := NormalizeConfig(p)
	var warnings []string

	switch fc.SelectionMode {
	case "fastest":
		cfg.Proxy.Country = "fastest"
		cfg.Proxy.Server = ""
	case "recommended":
		cfg.Proxy.Country = ""
		cfg.Proxy.Server = ""
	case "country":
		if fc.Country == "" {
			cfg.Proxy.Country = "fastest"
			warnings = append(warnings, "country mode selected without a country code; falling back to fastest")
		} else {
			cfg.Proxy.Country = fc.Country
		}
		cfg.Proxy.Server = ""
	case "server":
		if fc.Server == "" {
			cfg.Proxy.Country = ""
			warnings = append(warnings, "custom server mode selected without host:port; falling back to recommended")
		} else {
			cfg.Proxy.Country = ""
			cfg.Proxy.Server = fc.Server
		}
	}

	cfg.Proxy.Transport = fc.Transport
	cfg.Proxy.IPVersion = fc.IPVersion
	cfg.Proxy.UpstreamConnections = fc.UpstreamConnections
	cfg.Proxy.MaxConnections = fc.MaxConnections
	cfg.Proxy.IdleSleep = fc.IdleSleep

	if p.Settings.FirefoxVPN != nil && p.Settings.FirefoxVPN.SwitchThresholdPercent >= 50 && p.Settings.FirefoxVPN.SwitchThresholdPercent <= 100 {
		cfg.Accounts.SwitchThresholdPercent = p.Settings.FirefoxVPN.SwitchThresholdPercent
	}

	cfg.Network.HelloSplit = fc.HelloSplit
	cfg.Network.SharedRelayEnabled = *fc.SharedRelayEnabled
	cfg.Network.APIRelayEnabled = fc.APIRelayEnabled && fc.APIRelay != ""
	cfg.Network.APIRelay = fc.APIRelay
	cfg.Network.APIRelayECH = fc.APIRelayECH
	cfg.Network.APIRelayECHConfig = fc.APIRelayECHConfig

	if fc.APIRelayEnabled && fc.APIRelay == "" {
		warnings = append(warnings, "personal API relay is enabled but URL is empty; relay is disabled")
	}

	cfg.Network.WarpEnabled = *fc.WarpEnabled
	cfg.Network.WarpAlways = fc.WarpAlways && *fc.WarpEnabled
	cfg.Network.WarpOnly = fc.WarpOnly && *fc.WarpEnabled

	if len(fc.DNSServers) > 0 {
		cfg.DNS.Servers = append([]string(nil), fc.DNSServers...)
	} else {
		cfg.DNS.Servers = append([]string(nil), DefaultDNSServers...)
	}
	cfg.DNS.FallbackToSystem = *fc.DNSFallbackToSystem

	// Bridge-only invariant: Xray always owns routing and system/TUN listeners.
	cfg.Routing.Enabled = false
	if strings.TrimSpace(cfg.Routing.Region) == "" {
		cfg.Routing.Region = "ir"
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Routing.GeoSiteURL)), "https://") {
		cfg.Routing.GeoSiteURL = DefaultGeoSiteURL
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Routing.GeoIPURL)), "https://") {
		cfg.Routing.GeoIPURL = DefaultGeoIPURL
	}
	if strings.TrimSpace(cfg.Routing.UpdateInterval) == "" {
		cfg.Routing.UpdateInterval = "240h0m0s"
	}
	cfg.Routing.Direct = []string{}
	cfg.Routing.Block = []string{}
	cfg.Routing.Warp = []string{}
	cfg.Routing.ResolveDomains = false
	cfg.SystemProxy.Mode = "clear"
	cfg.Logging.Verbose = opts.VerboseLog

	if upRaw := strings.TrimSpace(opts.UpstreamURL); upRaw != "" {
		warnings = append(warnings, ApplyUpstreamProxy(&cfg, upRaw)...)
	}

	return cfg, warnings
}

// ApplyUpstreamProxy configures or clears network.upstream_proxy on cfg.
// When upstreamURL is non-empty, built-in WARP is disabled as required by arman-vpn-core.
func ApplyUpstreamProxy(cfg *DaemonConfig, upstreamURL string) []string {
	if cfg == nil {
		return nil
	}
	upRaw := strings.TrimSpace(upstreamURL)
	if upRaw == "" {
		cfg.Network.UpstreamProxyEnabled = false
		cfg.Network.UpstreamProxyType = ""
		cfg.Network.UpstreamProxy = ""
		cfg.Network.UpstreamProxyUsername = ""
		cfg.Network.UpstreamProxyPassword = ""
		return nil
	}
	kind, addr, user, pass, err := parseUpstreamProxyURL(upRaw)
	if err != nil {
		return []string{fmt.Sprintf("invalid upstream proxy URL %q: %v", upRaw, err)}
	}
	var warnings []string
	cfg.Network.UpstreamProxyEnabled = true
	cfg.Network.UpstreamProxyType = kind
	cfg.Network.UpstreamProxy = addr
	cfg.Network.UpstreamProxyUsername = user
	cfg.Network.UpstreamProxyPassword = pass
	// arman-vpn-core forbids combining upstream_proxy_enabled with WARP.
	if cfg.Network.WarpEnabled || cfg.Network.WarpAlways || cfg.Network.WarpOnly {
		warnings = append(warnings, "built-in WARP is disabled while chained over an upstream proxy")
	}
	cfg.Network.WarpEnabled = false
	cfg.Network.WarpAlways = false
	cfg.Network.WarpOnly = false
	if cfg.Proxy.Transport == "h3" {
		warnings = append(warnings, "HTTP/3 over QUIC is not used while chained over an upstream SOCKS5/HTTP proxy; arman-vpn-core automatically uses HTTP/2")
	}
	return warnings
}

// UpstreamHostPort extracts the normalized host:port from an upstream proxy URL (or "" if empty/invalid).
func UpstreamHostPort(upstreamURL string) string {
	upRaw := strings.TrimSpace(upstreamURL)
	if upRaw == "" {
		return ""
	}
	_, addr, _, _, err := parseUpstreamProxyURL(upRaw)
	if err != nil {
		return ""
	}
	return addr
}

// PreviewConfigJSON renders a redacted config.json preview and any warnings for UI inspection.
func PreviewConfigJSON(p model.Profile, opts RunOptions) (string, []string, error) {
	cfg, warnings := BuildDaemonConfig(nil, p, opts)
	if cfg.Network.UpstreamProxyPassword != "" {
		cfg.Network.UpstreamProxyPassword = "***"
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", warnings, err
	}
	return string(raw), warnings, nil
}

func parseUpstreamProxyURL(raw string) (kind, hostPort, username, password string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", "", err
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "socks5", "socks5h", "socks":
		kind = "socks5"
	case "http", "https":
		kind = "http"
	default:
		return "", "", "", "", fmt.Errorf("unsupported upstream scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return "", "", "", "", fmt.Errorf("missing host or port in %q", raw)
	}
	hostPort = net.JoinHostPort(host, port)
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	return kind, hostPort, username, password, nil
}
