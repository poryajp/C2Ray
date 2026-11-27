package model

import "time"

// AetherProfileConfig stores all non-Tor/non-Psiphon options for the CluvexStudio/Aether WARP/MASQUE core.
type AetherProfileConfig struct {
	Protocol           string `json:"protocol,omitempty"`             // masque, wg, wg-over-masque, gool, mim
	Transport          string `json:"transport,omitempty"`            // h3, h2
	NoQuicV2           bool   `json:"no_quic_v2,omitempty"`           // --no-quic-v2
	ScanMode           string `json:"scan_mode,omitempty"`            // turbo, balanced, thorough, verified, ironclad
	Noize              string `json:"noize,omitempty"`                // auto, off, light, firewall, balanced, gfw, aggressive
	IPVersion          string `json:"ip_version,omitempty"`           // v4, v6, both
	QuickReconnect     *bool  `json:"quick_reconnect,omitempty"`      // nil/true => --quick-reconnect, false => --no-quick-reconnect
	OuterEndpoint      string `json:"outer_endpoint,omitempty"`       // two-hop outer (wg-over-masque/gool/mim)
	InnerEndpoint      string `json:"inner_endpoint,omitempty"`       // two-hop inner (wg-over-masque/gool/mim)
	H2Peer             string `json:"h2_peer,omitempty"`              // --h2-peer
	MasqueSNI          string `json:"masque_sni,omitempty"`           // --masque-sni
	TLSVerify          bool   `json:"tls_verify,omitempty"`           // --tls-verify
	Fingerprint        string `json:"fingerprint,omitempty"`          // chrome, chrome-120, firefox, semi-python, go
	Fragment           bool   `json:"fragment,omitempty"`             // --fragment
	FragmentSize       string `json:"fragment_size,omitempty"`        // --fragment-size
	FragmentDelay      string `json:"fragment_delay,omitempty"`       // --fragment-delay
	ECH                bool   `json:"ech,omitempty"`                  // --ech auto (or ech_config)
	ECHConfig          string `json:"ech_config,omitempty"`           // optional base64 for --ech <base64>
	ECHDNS             string `json:"ech_dns,omitempty"`              // --ech-dns
	ECHDomain          string `json:"ech_domain,omitempty"`           // --ech-domain
	DNS                string `json:"dns,omitempty"`                  // --dns
	ExitLoc            string `json:"exit_loc,omitempty"`             // --exit-loc (e.g. !IR,AZ,RU or DE,NL)
	ExitLocSecs        int    `json:"exit_loc_secs,omitempty"`        // --exit-loc-secs
	Keepalive          int    `json:"keepalive,omitempty"`            // --keepalive (WireGuard)
	NoProfileRetry     bool   `json:"no_profile_retry,omitempty"`     // --no-profile-retry (WireGuard)
	NoDataCheck        bool   `json:"no_data_check,omitempty"`        // --no-data-check
	ValidateSecs       int    `json:"validate_secs,omitempty"`        // --validate-secs
	StartupSecs        int    `json:"startup_secs,omitempty"`         // --startup-secs
	ReconnectSecs      int    `json:"reconnect_secs,omitempty"`       // --reconnect-secs
	Perf               string `json:"perf,omitempty"`                 // "", low, medium, high
	Team               string `json:"team,omitempty"`                 // --team (Cloudflare Zero Trust)
	AccessClientID     string `json:"access_client_id,omitempty"`     // --access-id
	AccessClientSecret string `json:"access_client_secret,omitempty"` // --access-secret
	AccessToken        string `json:"access_token,omitempty"`         // --access-token
	Gateway            bool   `json:"gateway,omitempty"`              // --gateway
	APIAddress         string `json:"api_address,omitempty"`          // --api-address
	APISNI             string `json:"api_sni,omitempty"`              // --api-sni
	APIHost            string `json:"api_host,omitempty"`             // --api-host
	CustomArgs         string `json:"custom_args,omitempty"`          // optional hand-written CLI flags override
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
	HyUDPHopPorts             string               `json:"hy_udphop_ports,omitempty"`
	HyUDPHopInterval          string               `json:"hy_udphop_interval,omitempty"`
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
	Aether               *AetherProfileConfig `json:"aether,omitempty"`
	CustomJSON           string               `json:"custom_json,omitempty"`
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
