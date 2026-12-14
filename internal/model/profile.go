package model

import (
	"strings"
	"time"
)

// HysteriaRealmConfig configures Realm P2P NAT traversal in Hysteria 2.
type HysteriaRealmConfig struct {
	STUNServers         []string `json:"stun_servers,omitempty"`
	STUNTimeout         string   `json:"stun_timeout,omitempty"`
	PunchTimeout        string   `json:"punch_timeout,omitempty"`
	Insecure            bool     `json:"insecure,omitempty"`
	IPMode              string   `json:"ip_mode,omitempty"` // "", dual, v4, v6
	PortMappingEnabled  bool     `json:"port_mapping_enabled,omitempty"`
	PortMappingTimeout  string   `json:"port_mapping_timeout,omitempty"`
	PortMappingLifetime string   `json:"port_mapping_lifetime,omitempty"`
}

// HysteriaMimicConfig configures Linux eBPF/XDP UDP-as-TCP mimicry in Hysteria 2.
type HysteriaMimicConfig struct {
	Enabled   bool     `json:"enabled,omitempty"`
	Interface string   `json:"interface,omitempty"`
	XDPMode   string   `json:"xdp_mode,omitempty"`
	Path      string   `json:"path,omitempty"`
	ExtraArgs []string `json:"extra_args,omitempty"`
}

// HysteriaForwardEntry defines a single TCP or UDP port forwarding rule in Hysteria 2 standalone mode.
type HysteriaForwardEntry struct {
	Listen  string `json:"listen,omitempty"`
	Remote  string `json:"remote,omitempty"`
	Timeout string `json:"timeout,omitempty"`
}

// HysteriaTUNConfig configures Hysteria 2 built-in TUN interface in standalone mode.
type HysteriaTUNConfig struct {
	Enabled          bool     `json:"enabled,omitempty"`
	Name             string   `json:"name,omitempty"`
	MTU              uint32   `json:"mtu,omitempty"`
	Timeout          string   `json:"timeout,omitempty"`
	IPv4             string   `json:"ipv4,omitempty"`
	IPv6             string   `json:"ipv6,omitempty"`
	RouteIPv4        []string `json:"route_ipv4,omitempty"`
	RouteIPv6        []string `json:"route_ipv6,omitempty"`
	RouteIPv4Exclude []string `json:"route_ipv4_exclude,omitempty"`
	RouteIPv6Exclude []string `json:"route_ipv6_exclude,omitempty"`
}

// HysteriaProfileConfig stores all Hysteria v2.14.0 native client configuration fields.
type HysteriaProfileConfig struct {
	RunMode                 string                 `json:"run_mode,omitempty"` // "", bridge, standalone
	ServerOverride          string                 `json:"server_override,omitempty"`
	FastOpen                bool                   `json:"fast_open,omitempty"`
	Lazy                    bool                   `json:"lazy,omitempty"`
	MinHopInterval          string                 `json:"min_hop_interval,omitempty"`
	MaxHopInterval          string                 `json:"max_hop_interval,omitempty"`
	GeckoMinPacketSize      int                    `json:"gecko_min_packet_size,omitempty"`
	GeckoMaxPacketSize      int                    `json:"gecko_max_packet_size,omitempty"`
	CAPath                  string                 `json:"ca_path,omitempty"`
	CAPEM                   string                 `json:"ca_pem,omitempty"`
	ClientCertPath          string                 `json:"client_cert_path,omitempty"`
	ClientCertPEM           string                 `json:"client_cert_pem,omitempty"`
	ClientKeyPath           string                 `json:"client_key_path,omitempty"`
	ClientKeyPEM            string                 `json:"client_key_pem,omitempty"`
	InitStreamReceiveWindow uint64                 `json:"init_stream_receive_window,omitempty"`
	MaxStreamReceiveWindow  uint64                 `json:"max_stream_receive_window,omitempty"`
	InitConnReceiveWindow   uint64                 `json:"init_conn_receive_window,omitempty"`
	MaxConnReceiveWindow    uint64                 `json:"max_conn_receive_window,omitempty"`
	MaxIdleTimeoutStr       string                 `json:"max_idle_timeout_str,omitempty"`
	KeepAlivePeriodStr      string                 `json:"keep_alive_period_str,omitempty"`
	DisableChromeParrot     bool                   `json:"disable_chrome_parrot,omitempty"`
	BindInterface           string                 `json:"bind_interface,omitempty"`
	FirewallMark            uint32                 `json:"firewall_mark,omitempty"`
	FdControlUnixSocket     string                 `json:"fd_control_unix_socket,omitempty"`
	BBRProfile              string                 `json:"bbr_profile,omitempty"` // "", standard, conservative, aggressive
	BandwidthUp             string                 `json:"bandwidth_up,omitempty"`
	BandwidthDown           string                 `json:"bandwidth_down,omitempty"`
	DisableLossCompensation bool                   `json:"disable_loss_compensation,omitempty"`
	Realm                   *HysteriaRealmConfig   `json:"realm,omitempty"`
	Mimic                   *HysteriaMimicConfig   `json:"mimic,omitempty"`
	Socks5DisableUDP        bool                   `json:"socks5_disable_udp,omitempty"`
	HTTPRealm               string                 `json:"http_realm,omitempty"`
	TCPForwarding           []HysteriaForwardEntry `json:"tcp_forwarding,omitempty"`
	UDPForwarding           []HysteriaForwardEntry `json:"udp_forwarding,omitempty"`
	TCPTProxyListen         string                 `json:"tcp_tproxy_listen,omitempty"`
	UDPTProxyListen         string                 `json:"udp_tproxy_listen,omitempty"`
	UDPTProxyTimeout        string                 `json:"udp_tproxy_timeout,omitempty"`
	TCPRedirectListen       string                 `json:"tcp_redirect_listen,omitempty"`
	TUN                     *HysteriaTUNConfig     `json:"tun,omitempty"`
	UseCustomYAML           bool                   `json:"use_custom_yaml,omitempty"`
	CustomYAML              string                 `json:"custom_yaml,omitempty"`
}

// IsHysteriaProtocol reports whether proto refers to Hysteria 2.
func IsHysteriaProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "hysteria2" || p == "hy2"
}

// IsNativeHysteriaProfile reports whether p is configured to run on the standalone Hysteria 2 core.
func IsNativeHysteriaProfile(p Profile) bool {
	return !p.IsCustom && IsHysteriaProtocol(p.Protocol) && strings.EqualFold(strings.TrimSpace(p.Settings.HyCore), "hysteria")
}

// IsStandaloneHysteriaProfile reports whether p should run Hysteria in direct standalone mode without Xray.
func IsStandaloneHysteriaProfile(p Profile, xrayInstalled bool) bool {
	if !IsNativeHysteriaProfile(p) {
		return false
	}
	if !xrayInstalled {
		return true
	}
	return p.Settings.Hysteria != nil && strings.EqualFold(strings.TrimSpace(p.Settings.Hysteria.RunMode), "standalone")
}

// PsiphonProfileConfig stores all configuration options for standalone psiphon-tunnel-core
// and Aether-integrated Psiphon modes.
type PsiphonProfileConfig struct {
	RunMode              string   `json:"run_mode,omitempty"`               // "", bridge, standalone (for protocol=="psiphon")
	Region               string   `json:"region,omitempty"`                 // "", DE, US, NL, GB, JP, ... (2-letter ISO code)
	Mode                 string   `json:"mode,omitempty"`                   // auto, cdn, direct
	LimitProtocols       []string `json:"limit_protocols,omitempty"`        // optional fine-grained LimitTunnelProtocols override
	CDNSets              []string `json:"cdn_sets,omitempty"`               // FrontedMeekCDNScanBuiltInSets
	CDNIPs               string   `json:"cdn_ips,omitempty"`                // comma/newline IP/CIDR candidates for FrontedMeekCDNScanSpec
	CDNSNI               string   `json:"cdn_sni,omitempty"`                // comma/newline SNI server names for FrontedMeekCDNScanSpec
	UseBuiltInCDNSpec    *bool    `json:"use_builtin_cdn_spec,omitempty"`   // FrontedMeekCDNScanUseBuiltInSpec
	DisableTactics       *bool    `json:"disable_tactics,omitempty"`        // DisableTactics (forced true when chained over proxy unless custom JSON overrides)
	ReadyTimeoutSecs     int      `json:"ready_timeout_secs,omitempty"`     // startup wait timeout (default 180)
	ServerEntries        string   `json:"server_entries,omitempty"`         // optional inline embedded server entries (-serverList)
	ServerListURL        string   `json:"server_list_url,omitempty"`        // optional RemoteServerListURLs override
	PropagationChannelID string   `json:"propagation_channel_id,omitempty"` // default FFFFFFFFFFFFFFFF
	SponsorID            string   `json:"sponsor_id,omitempty"`             // default FFFFFFFFFFFFFFFF
	CustomConfigJSON     string   `json:"custom_config_json,omitempty"`     // optional JSON/JSONC overlay merged onto generated config
}

// IsPsiphonProtocol reports whether proto refers to standalone Psiphon.
func IsPsiphonProtocol(proto string) bool {
	return strings.EqualFold(strings.TrimSpace(proto), "psiphon")
}

// FirefoxVPNProfileConfig stores configuration options for the Firefox VPN core (arman-vpn-core).
type FirefoxVPNProfileConfig struct {
	SelectionMode          string   `json:"selection_mode,omitempty"`           // fastest, recommended, country, server
	Country                string   `json:"country,omitempty"`                  // ISO-2 country code when selection_mode == "country"
	Server                 string   `json:"server,omitempty"`                   // exact host:port when selection_mode == "server"
	AccountID              string   `json:"account_id,omitempty"`               // optional preferred account ID on activation
	SwitchThresholdPercent float64  `json:"switch_threshold_percent,omitempty"` // 50..100 (default 95)
	Transport              string   `json:"transport,omitempty"`                // h2 (default), h3, h1
	IPVersion              string   `json:"ip_version,omitempty"`               // auto, dual, ipv4, ipv6, ipv6_first
	UpstreamConnections    int      `json:"upstream_connections,omitempty"`     // 1..8 (default 1)
	MaxConnections         int      `json:"max_connections,omitempty"`          // default 256 (0 = unlimited)
	IdleSleep              string   `json:"idle_sleep,omitempty"`               // e.g. 15m, 5m, 0s
	HelloSplit             string   `json:"hello_split,omitempty"`              // auto, off, sni, first-byte, record
	SharedRelayEnabled     *bool    `json:"shared_relay_enabled,omitempty"`     // default true
	APIRelayEnabled        bool     `json:"api_relay_enabled,omitempty"`
	APIRelay               string   `json:"api_relay,omitempty"`                // https://relay.example/?secret=...
	APIRelayECH            string   `json:"api_relay_ech,omitempty"`            // on, require, off
	APIRelayECHConfig      string   `json:"api_relay_ech_config,omitempty"`     // domain or base64 ECHConfigList
	WarpEnabled            *bool    `json:"warp_enabled,omitempty"`             // default true (uses shared aether binary)
	WarpAlways             bool     `json:"warp_always,omitempty"`
	WarpOnly               bool     `json:"warp_only,omitempty"`
	DNSServers             []string `json:"dns_servers,omitempty"`              // empty = automatic DoH
	DNSFallbackToSystem    *bool    `json:"dns_fallback_to_system,omitempty"`   // default true
}

// IsFirefoxVPNProtocol reports whether proto refers to the Firefox VPN core.
func IsFirefoxVPNProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "firefoxvpn" || p == "ffvpn" || p == "armanvpn"
}

// IsFirefoxVPNProfile reports whether p is a non-custom Firefox VPN profile.
func IsFirefoxVPNProfile(p Profile) bool {
	return !p.IsCustom && IsFirefoxVPNProtocol(p.Protocol)
}

// IsMozillaAllowedPort reports whether port is allowed by Mozilla's Fastly proxy servers.
func IsMozillaAllowedPort(port int, udp bool) bool {
	if !udp {
		return port == 80 || port == 443 || port == 8080 || port == 8443
	}
	return port == 80 || port == 443 || port == 3478 || port == 8080 || port == 8443 || (port >= 49152 && port <= 65534)
}

// IsStandalonePsiphonProfile reports whether p should run Psiphon in direct standalone mode without Xray.
func IsStandalonePsiphonProfile(p Profile, xrayInstalled bool) bool {
	if p.IsCustom || !IsPsiphonProtocol(p.Protocol) {
		return false
	}
	if p.Settings.DialerProxyID != nil && *p.Settings.DialerProxyID > 0 {
		return false
	}
	if !xrayInstalled {
		return true
	}
	return p.Settings.Psiphon != nil && strings.EqualFold(strings.TrimSpace(p.Settings.Psiphon.RunMode), "standalone")
}

// IsPsiphonCarrier reports whether p exposes a Psiphon TCP-only SOCKS5 carrier (standalone psiphon or Aether in chain/only mode).
func IsPsiphonCarrier(p Profile) bool {
	if IsPsiphonProtocol(p.Protocol) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(p.Protocol), "aether") && p.Settings.Aether != nil {
		m := strings.ToLower(strings.TrimSpace(p.Settings.Aether.PsiphonMode))
		return m == "only" || m == "chain"
	}
	return false
}

// IsUDPOnlyTarget reports whether p requires UDP transport and cannot be chained over a TCP-only carrier like Psiphon.
func IsUDPOnlyTarget(p Profile) bool {
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto == "wireguard" || proto == "wg" || IsHysteriaProtocol(proto) {
		return true
	}
	netName := strings.ToLower(strings.TrimSpace(p.Settings.Network))
	if netName == "" {
		netName = strings.ToLower(strings.TrimSpace(p.Network))
	}
	if netName == "kcp" {
		return true
	}
	if proto == "aether" {
		ap := "masque"
		tr := "h3"
		if p.Settings.Aether != nil {
			if v := strings.ToLower(strings.TrimSpace(p.Settings.Aether.Protocol)); v != "" {
				ap = v
			}
			if v := strings.ToLower(strings.TrimSpace(p.Settings.Aether.Transport)); v != "" {
				tr = v
			}
		}
		if ap == "wg" || ap == "wireguard" || ap == "warp" || ap == "gool" || ap == "gool-classic" || ap == "wiw" || ap == "warp-in-warp" {
			return true
		}
		if (ap == "masque" || ap == "mim" || ap == "masque-in-masque" || ap == "wg-over-masque") && tr != "h2" {
			return true
		}
	}
	return false
}

// AetherProfileConfig stores all non-Tor options for the CluvexStudio/Aether WARP/MASQUE core.
type AetherProfileConfig struct {
	Protocol           string                `json:"protocol,omitempty"`             // masque, wg, wg-over-masque, gool, mim
	Transport          string                `json:"transport,omitempty"`            // h3, h2
	HandshakeVia       string                `json:"handshake_via,omitempty"`        // --handshake-via (2-letter region like DE or socks5:// / http:// proxy URL)
	NAT64              string                `json:"nat64,omitempty"`                // --nat64 (auto/"", off, NL,GB,FI,US, or /96 prefixes)
	Opener             string                `json:"opener,omitempty"`               // --opener (auto/"", stun, quic-v2, off)
	NoQuicV2           bool                  `json:"no_quic_v2,omitempty"`           // --no-quic-v2
	ScanMode           string                `json:"scan_mode,omitempty"`            // turbo, balanced, thorough, verified, ironclad
	Noize              string                `json:"noize,omitempty"`                // auto, off, light, firewall, balanced, gfw, aggressive
	IPVersion          string                `json:"ip_version,omitempty"`           // v4, v6, both
	QuickReconnect     *bool                 `json:"quick_reconnect,omitempty"`      // nil/true => --quick-reconnect, false => --no-quick-reconnect
	OuterEndpoint      string                `json:"outer_endpoint,omitempty"`       // two-hop outer (wg-over-masque/gool/mim)
	InnerEndpoint      string                `json:"inner_endpoint,omitempty"`       // two-hop inner (wg-over-masque/gool/mim)
	H2Peer             string                `json:"h2_peer,omitempty"`              // --h2-peer
	MasqueSNI          string                `json:"masque_sni,omitempty"`           // --masque-sni (single, comma list, or auto)
	TLSVerify          bool                  `json:"tls_verify,omitempty"`           // --tls-verify
	Insecure           bool                  `json:"insecure,omitempty"`             // --insecure
	Fingerprint        string                `json:"fingerprint,omitempty"`          // chrome, chrome-120, firefox, semi-python, go
	Fragment           bool                  `json:"fragment,omitempty"`             // --fragment
	FragmentSize       string                `json:"fragment_size,omitempty"`        // --fragment-size
	FragmentDelay      string                `json:"fragment_delay,omitempty"`       // --fragment-delay
	ECH                bool                  `json:"ech,omitempty"`                  // --ech auto (or ech_config)
	ECHConfig          string                `json:"ech_config,omitempty"`           // optional base64 for --ech <base64>
	ECHDNS             string                `json:"ech_dns,omitempty"`              // --ech-dns
	ECHDomain          string                `json:"ech_domain,omitempty"`           // --ech-domain
	DNS                string                `json:"dns,omitempty"`                  // --dns
	ExitLoc            string                `json:"exit_loc,omitempty"`             // --exit-loc (e.g. !IR,AZ,RU or DE,NL)
	ExitLocSecs        int                   `json:"exit_loc_secs,omitempty"`        // --exit-loc-secs
	Keepalive          int                   `json:"keepalive,omitempty"`            // --keepalive (WireGuard)
	NoProfileRetry     bool                  `json:"no_profile_retry,omitempty"`     // --no-profile-retry (WireGuard)
	NoDataCheck        bool                  `json:"no_data_check,omitempty"`        // --no-data-check
	ValidateSecs       int                   `json:"validate_secs,omitempty"`        // --validate-secs
	StartupSecs        int                   `json:"startup_secs,omitempty"`         // --startup-secs
	ReconnectSecs      int                   `json:"reconnect_secs,omitempty"`       // --reconnect-secs
	Perf               string                `json:"perf,omitempty"`                 // "", low, medium, high
	Team               string                `json:"team,omitempty"`                 // --team (Cloudflare Zero Trust)
	AccessClientID     string                `json:"access_client_id,omitempty"`     // --access-id
	AccessClientSecret string                `json:"access_client_secret,omitempty"` // --access-secret
	AccessToken        string                `json:"access_token,omitempty"`         // --access-token
	Gateway            bool                  `json:"gateway,omitempty"`              // --gateway
	APIAddress         string                `json:"api_address,omitempty"`          // --api-address
	APISNI             string                `json:"api_sni,omitempty"`              // --api-sni
	APIHost            string                `json:"api_host,omitempty"`             // --api-host
	RouteBlock         string                `json:"route_block,omitempty"`          // --route-block
	RouteDirect        string                `json:"route_direct,omitempty"`         // --route-direct
	PsiphonMode        string                `json:"psiphon_mode,omitempty"`         // "", off, chain, reverse, only
	Psiphon            *PsiphonProfileConfig `json:"psiphon,omitempty"`              // optional Psiphon settings for Aether Psiphon modes
	CustomArgs         string                `json:"custom_args,omitempty"`          // optional hand-written CLI flags override
}

// ProfileSettings stores protocol-specific outbound, transport, TLS/REALITY, FinalMask, and Aether fields.
type ProfileSettings struct {
	UUID                 string               `json:"uuid,omitempty"`
	Password             string               `json:"password,omitempty"`
	Username             string               `json:"username,omitempty"`
	Method               string               `json:"method,omitempty"`
	Encryption                string               `json:"encryption,omitempty"`
	Flow                      string               `json:"flow,omitempty"`
	TestPre                   int                  `json:"testpre,omitempty"`
	TestSeed                  []int                `json:"testseed,omitempty"`
	AlterID                   int                  `json:"alter_id,omitempty"`
	Security                  string               `json:"security,omitempty"`
	UOT                       bool                 `json:"uot,omitempty"`
	UoTVersion                int                  `json:"uot_version,omitempty"`
	Obfs                      string               `json:"obfs,omitempty"`
	ObfsPassword              string               `json:"obfs_password,omitempty"`
	UpMbps                    int                  `json:"up_mbps,omitempty"`
	DownMbps                  int                  `json:"down_mbps,omitempty"`
	HyCongestion              string               `json:"hy_congestion,omitempty"`
	HyUDPIdleTimeout          int                  `json:"hy_udp_idle_timeout,omitempty"`
	HyMaxIdleTimeout          int                  `json:"hy_max_idle_timeout,omitempty"`
	HyKeepAlivePeriod         int                  `json:"hy_keep_alive_period,omitempty"`
	HyDisablePMTU             bool                 `json:"hy_disable_pmtu,omitempty"`
	HyUDPHopPorts             string                 `json:"hy_udphop_ports,omitempty"`
	HyUDPHopInterval          string                 `json:"hy_udphop_interval,omitempty"`
	HyCore                    string                 `json:"hy_core,omitempty"` // "", xray, hysteria
	Hysteria                  *HysteriaProfileConfig `json:"hysteria,omitempty"`
	TLS                       string               `json:"tls,omitempty"`
	SNI                       string               `json:"sni,omitempty"`
	Fingerprint               string               `json:"fingerprint,omitempty"`
	TLSMinVersion             string               `json:"tls_min_version,omitempty"`
	TLSMaxVersion             string               `json:"tls_max_version,omitempty"`
	PublicKey                 string               `json:"public_key,omitempty"`
	ShortID                   string               `json:"short_id,omitempty"`
	SpiderX                   string               `json:"spider_x,omitempty"`
	MLDSA65Verify             string               `json:"mldsa65_verify,omitempty"`
	ALPN                      []string             `json:"alpn,omitempty"`
	AllowInsecure             bool                 `json:"allow_insecure,omitempty"`
	ECHConfigList             string               `json:"ech_config_list,omitempty"`
	ECHForceQuery             string               `json:"ech_force_query,omitempty"`
	VerifyPeerCertByName      string               `json:"verify_peer_cert_by_name,omitempty"`
	PinnedPeerCertSha256      string               `json:"pinned_peer_cert_sha256,omitempty"`
	Network                   string               `json:"network,omitempty"`
	Host                      string               `json:"host,omitempty"`
	Path                      string               `json:"path,omitempty"`
	Mode                      string               `json:"mode,omitempty"`
	ServiceName               string               `json:"service_name,omitempty"`
	Authority                 string               `json:"authority,omitempty"`
	GRPCIdleTimeout           int                  `json:"grpc_idle_timeout,omitempty"`
	GRPCHealthCheckTimeout    int                  `json:"grpc_health_check_timeout,omitempty"`
	GRPCPermitWithoutStream   bool                 `json:"grpc_permit_without_stream,omitempty"`
	GRPCInitialWindowsSize    int                  `json:"grpc_initial_windows_size,omitempty"`
	GRPCUserAgent             string               `json:"grpc_user_agent,omitempty"`
	HeaderType                string               `json:"header_type,omitempty"`
	Seed                      string               `json:"seed,omitempty"`
	KCPMTU                    int                  `json:"kcp_mtu,omitempty"`
	KCPTTI                    int                  `json:"kcp_tti,omitempty"`
	KCPUplink                 int                  `json:"kcp_uplink,omitempty"`
	KCPDownlink               int                  `json:"kcp_downlink,omitempty"`
	KCPCongestion             bool                 `json:"kcp_congestion,omitempty"`
	KCPCwndMultiplier         int                  `json:"kcp_cwnd_multiplier,omitempty"`
	KCPMaxSendingWindow       int                  `json:"kcp_max_sending_window,omitempty"`
	WSHeartbeat               int                  `json:"ws_heartbeat,omitempty"`
	XHTTPNoGRPCHeader         bool                 `json:"xhttp_no_grpc_header,omitempty"`
	XHTTPNoSSEHeader          bool                 `json:"xhttp_no_sse_header,omitempty"`
	XHTTPPaddingBytes         string               `json:"xhttp_padding_bytes,omitempty"`
	XHTTPScMaxEachPostBytes   string               `json:"xhttp_sc_max_each_post_bytes,omitempty"`
	XHTTPScMinPostsIntervalMs string               `json:"xhttp_sc_min_posts_interval_ms,omitempty"`
	ExtraJSON                 string               `json:"extra_json,omitempty"`
	XHTTPRawJSON              string               `json:"xhttp_raw_json,omitempty"`
	FinalMaskJSON             string               `json:"finalmask_json,omitempty"`
	SockoptJSON               string               `json:"sockopt_json,omitempty"`
	DialMode                  string               `json:"dial_mode,omitempty"`
	SendThrough               string               `json:"send_through,omitempty"`
	TargetStrategy            string               `json:"target_strategy,omitempty"`
	DialerProxyID             *int64               `json:"dialer_proxy_id,omitempty"`
	WGSecretKey               string               `json:"wg_secret_key,omitempty"`
	WGPublicKey               string               `json:"wg_public_key,omitempty"`
	WGPresharedKey            string               `json:"wg_preshared_key,omitempty"`
	WGAddress                 []string             `json:"wg_address,omitempty"`
	WGAllowedIPs              []string             `json:"wg_allowed_ips,omitempty"`
	WGKeepAlive               int                  `json:"wg_keep_alive,omitempty"`
	WGMTU                     int                  `json:"wg_mtu,omitempty"`
	WGReserved                []int                `json:"wg_reserved,omitempty"`
	WGNoKernelTun             bool                 `json:"wg_no_kernel_tun,omitempty"`
	WGRemoteDNS               []string             `json:"wg_remote_dns,omitempty"`
	WGDomainStrategy          string               `json:"wg_domain_strategy,omitempty"`
	Aether               *AetherProfileConfig     `json:"aether,omitempty"`
	DNSTunnel            *DNSTunnelProfileConfig  `json:"dnstunnel,omitempty"`
	Psiphon              *PsiphonProfileConfig    `json:"psiphon,omitempty"`
	FirefoxVPN           *FirefoxVPNProfileConfig `json:"firefoxvpn,omitempty"`
	CustomJSON           string                   `json:"custom_json,omitempty"`
}

// MasterStormConfig stores tuning options specific to MasterDnsVPN and StormDNS.
type MasterStormConfig struct {
	BalancingStrategy   int     `json:"balancing_strategy,omitempty"`    // 0..9 (default 9)
	UploadDupCount      int     `json:"upload_dup_count,omitempty"`      // 1..N
	DownloadDupCount    int     `json:"download_dup_count,omitempty"`    // 1..N
	UploadSetupDupCount int     `json:"upload_setup_dup_count,omitempty"`
	DownloadSetupDupCnt int     `json:"download_setup_dup_count,omitempty"`
	ARQWindowSize       int     `json:"arq_window_size,omitempty"`
	PingWatchdogSec     float64 `json:"ping_watchdog_sec,omitempty"`
	LocalDNSEnabled     bool    `json:"local_dns_enabled,omitempty"`
	RecheckInactive     bool    `json:"recheck_inactive,omitempty"`
	AutoDisableTimeout  bool    `json:"auto_disable_timeout,omitempty"`
}

// CottenDNSConfig stores tunnel, transport, IP-mode, and rate-limiting options for CottenDNS.
type CottenDNSConfig struct {
	TunnelMode            string  `json:"tunnel_mode,omitempty"`              // legacy, cottenmax
	ConfigPreset          string  `json:"config_preset,omitempty"`            // default, speed, survival, tcp-survival, master-storm
	TransportMode         string  `json:"transport_mode,omitempty"`           // preset, auto, udp, tcp, dot, doh
	DeliveryMode          string  `json:"delivery_mode,omitempty"`            // preset, default, ...
	QNameMode             string  `json:"qname_mode,omitempty"`               // preset, default, ...
	IPMode                string  `json:"ip_mode,omitempty"`                  // preset, auto, dual, ipv4, ipv6
	QueryRateLimit        string  `json:"query_rate_limit,omitempty"`         // off or numeric QPS
	QueryRateScope        string  `json:"query_rate_scope,omitempty"`         // total, resolver, domain
	QueryRateBurst        int     `json:"query_rate_burst,omitempty"`
	QueryTimingJitter     float64 `json:"query_timing_jitter,omitempty"`
	TLSServerName         string  `json:"tls_server_name,omitempty"`
	TLSPin                string  `json:"tls_pin,omitempty"`
	TLSInsecureSkipVerify bool    `json:"tls_insecure_skip_verify,omitempty"`
	DoTPort               int     `json:"dot_port,omitempty"`
	DoHPort               int     `json:"doh_port,omitempty"`
	DoHPath               string  `json:"doh_path,omitempty"`
}

// CottenMaxConfig stores CottenMax-specific options (traffic profiles, FEC, padding, discovery).
type CottenMaxConfig struct {
	TrafficProfile        string `json:"traffic_profile,omitempty"`        // full, low
	LowReductionPct       int    `json:"low_reduction_pct,omitempty"`      // 10..90 (default 35)
	FECDownloadEnabled    bool   `json:"fec_download_enabled,omitempty"`
	FECDataShards         int    `json:"fec_data_shards,omitempty"`        // 2..16 (default 4)
	FECParityShards       int    `json:"fec_parity_shards,omitempty"`      // 1..4 (default 1)
	DNSPaddingBlockSize   int    `json:"dns_padding_block_size,omitempty"`
	QNameLabelJitter      bool   `json:"qname_label_jitter,omitempty"`
	QNameLossGuard        *bool  `json:"qname_loss_guard,omitempty"`
	HoldMs                int    `json:"hold_ms,omitempty"`
	MaxInflight           int    `json:"max_inflight,omitempty"`           // up to 4096 (default 256)
	DiscoveryEnabled      *bool  `json:"discovery_enabled,omitempty"`
	DiscoveryCountry      string `json:"discovery_country,omitempty"`
	DiscoveryWant         int    `json:"discovery_want,omitempty"`         // up to 4096 (default 16)
	DiscoveryConcurrency  int    `json:"discovery_concurrency,omitempty"`
	DiscoveryPaceMs       int    `json:"discovery_pace_ms,omitempty"`
	DiscoverySampleRanges int    `json:"discovery_sample_ranges,omitempty"`
}

// SoarConfig stores transport, discovery, and QNAME/stream tuning for native Lantern Soar.
type SoarConfig struct {
	Preset               string `json:"preset,omitempty"`                 // default, conservative, fast
	Transport            string `json:"transport,omitempty"`              // auto, on, only, off
	Discovery            *bool  `json:"discovery,omitempty"`
	Country              string `json:"country,omitempty"`                // IR, GLOBAL (or "")
	DiscoveryWant        int    `json:"discovery_want,omitempty"`
	DiscoveryConcurrency int    `json:"discovery_concurrency,omitempty"`
	DiscoveryPaceMs      int    `json:"discovery_pace_ms,omitempty"`
	SampleRanges         int    `json:"sample_ranges,omitempty"`
	SafeQName            int    `json:"safe_qname,omitempty"`
	MaxQName             int    `json:"max_qname,omitempty"`
	MaxAnswer            int    `json:"max_answer,omitempty"`
	HoldMs               int    `json:"hold_ms,omitempty"`
	MaxInflight          int    `json:"max_inflight,omitempty"`
	MaxPathWindow        int    `json:"max_path_window,omitempty"`
	MaxStreams           int    `json:"max_streams,omitempty"`
	StreamWindowKiB      int    `json:"stream_window_kib,omitempty"`
	SendBufferKiB        int    `json:"send_buffer_kib,omitempty"`
	SessionIdleSeconds   int    `json:"session_idle_seconds,omitempty"`
	DialTimeoutSeconds   int    `json:"dial_timeout_seconds,omitempty"`
}

// DNSTunnelProfileConfig stores unified settings for MasterDNS, StormDNS, CottenDNS, CottenMax, and Soar.
type DNSTunnelProfileConfig struct {
	Engine            string             `json:"engine"`                        // cottendns, masterdns, stormdns, soar
	Domains           []string           `json:"domains,omitempty"`
	StandbyDomains    []string           `json:"standby_domains,omitempty"`
	EncryptionKey     string             `json:"encryption_key,omitempty"`
	EncryptionMethod  int                `json:"encryption_method,omitempty"`   // 0..5
	ResolverProfileID *int64             `json:"resolver_profile_id,omitempty"` // Phase 2 shared resolver pool
	Resolvers         []string           `json:"resolvers,omitempty"`
	StartupMode       string             `json:"startup_mode,omitempty"`        // resolvers, logs
	LogBasedVerify    *bool              `json:"log_based_verify,omitempty"`
	TrafficWarmup     bool               `json:"traffic_warmup,omitempty"`
	MasterStorm       *MasterStormConfig `json:"master_storm,omitempty"`
	Cotten            *CottenDNSConfig   `json:"cotten,omitempty"`
	CottenMax         *CottenMaxConfig   `json:"cotten_max,omitempty"`
	Soar              *SoarConfig        `json:"soar,omitempty"`
	RawTOMLOverrides  string             `json:"raw_toml_overrides,omitempty"`
}

// IsDNSTunnelProtocol reports whether proto refers to a DNS tunnel profile.
func IsDNSTunnelProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "dnstunnel" || p == "dns-tunnel"
}

// IsDNSTunnelProfile reports whether p is a non-custom DNS tunnel profile.
func IsDNSTunnelProfile(p Profile) bool {
	return !p.IsCustom && IsDNSTunnelProtocol(p.Protocol)
}

// DNSTunnelEngineLabel returns a human-readable engine/mode label for a DNS tunnel profile.
func DNSTunnelEngineLabel(p Profile) string {
	if p.Settings.DNSTunnel == nil {
		return "DNS Tunnel"
	}
	switch strings.ToLower(strings.TrimSpace(p.Settings.DNSTunnel.Engine)) {
	case "cottendns":
		if p.Settings.DNSTunnel.Cotten != nil && strings.EqualFold(strings.TrimSpace(p.Settings.DNSTunnel.Cotten.TunnelMode), "cottenmax") {
			return "CottenMax"
		}
		return "CottenDNS"
	case "masterdns":
		return "MasterDNS"
	case "stormdns":
		return "StormDNS"
	case "soar":
		return "Soar"
	default:
		return "DNS Tunnel"
	}
}

// TestResult captures the latest latency and throughput measurements for a profile.
// A negative metric value (-1) denotes timeout/failure for that specific test mode.
type TestResult struct {
	ProfileID   int64     `json:"profile_id"`
	TCPingMS    *int      `json:"tcping_ms,omitempty"`
	DelayMS     *int      `json:"delay_ms,omitempty"`
	SpeedMbps   *float64  `json:"speed_mbps,omitempty"`
	ExitIP      string    `json:"exit_ip,omitempty"`
	ExitCountry string    `json:"exit_country,omitempty"`
	Error       string    `json:"error,omitempty"`
	TCPingError string    `json:"tcping_error,omitempty"`
	DelayError  string    `json:"delay_error,omitempty"`
	SpeedError  string    `json:"speed_error,omitempty"`
	TestedAt    time.Time `json:"tested_at"`
}

// Profile represents a single server configuration or custom Xray JSON config.
type Profile struct {
	ID             int64           `json:"id"`
	SubscriptionID *int64          `json:"subscription_id,omitempty"`
	Remark         string          `json:"remark"`
	Protocol       string          `json:"protocol"`
	Address        string          `json:"address"`
	Port           int             `json:"port"`
	Network        string          `json:"network"`
	Security       string          `json:"security"`
	Settings       ProfileSettings `json:"settings"`
	ShareLink      string          `json:"share_link"`
	IsCustom       bool            `json:"is_custom"`
	IsActive       bool            `json:"is_active"`
	SortOrder      int             `json:"sort_order"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	TestResult     *TestResult     `json:"test_result,omitempty"`
}

// Subscription represents a remote subscription feed and its group metadata.
type Subscription struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	URL               string     `json:"url"`
	UserAgent         string     `json:"user_agent"`
	UpdateIntervalMin int        `json:"update_interval_min"`
	FilterRegex       string     `json:"filter_regex"`
	ExcludeRegex      string     `json:"exclude_regex"`
	UseProxy          bool       `json:"use_proxy"`
	UploadUsed        int64      `json:"upload_used"`
	DownloadUsed      int64      `json:"download_used"`
	TotalBytes        int64      `json:"total_bytes"`
	ExpireAt          *time.Time `json:"expire_at,omitempty"`
	LastUpdatedAt     *time.Time `json:"last_updated_at,omitempty"`
	SortOrder         int        `json:"sort_order"`
	CreatedAt         time.Time  `json:"created_at"`
	ProfileCount      int        `json:"profile_count"`
}

// RoutingRule represents a user-defined or preset Xray routing rule.
type RoutingRule struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	OutboundTag string   `json:"outbound_tag"`
	Domains     []string `json:"domains"`
	IPs         []string `json:"ips"`
	Ports       string   `json:"ports"`
	Network     string   `json:"network"`
	Protocols   []string `json:"protocols"`
	SortOrder   int      `json:"sort_order"`
}
