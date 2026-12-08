package model

// InboundSettings defines local proxy listeners exposed by Xray.
type InboundSettings struct {
	SocksPort         int    `json:"socks_port"`
	SocksUDP          bool   `json:"socks_udp"`
	SocksAuth         bool   `json:"socks_auth"`
	SocksUsername     string `json:"socks_username"`
	SocksPassword     string `json:"socks_password"`
	SocksUDPAddress   string `json:"socks_udp_address"`
	HTTPPort          int    `json:"http_port"`
	AllowLAN          bool   `json:"allow_lan"`
	SniffingEnabled   bool   `json:"sniffing_enabled"`
	SniffingRouteOnly bool   `json:"sniffing_route_only"`
}

// GeoSettings defines the source and auto-update cadence for geoip/geosite files.
type GeoSettings struct {
	Source          string `json:"source"`
	GeoIPURL        string `json:"geoip_url"`
	GeoSiteURL      string `json:"geosite_url"`
	AutoUpdateHours int    `json:"auto_update_hours"`
}

// TestSettings controls TCPing, real delay, and speed test behavior.
type TestSettings struct {
	RealDelayURL     string `json:"real_delay_url"`
	SpeedTestURL     string `json:"speed_test_url"`
	TimeoutSec       int    `json:"timeout_sec"`
	SpeedTimeoutSec  int    `json:"speed_timeout_sec"`
	DelayConcurrency int    `json:"delay_concurrency"`
	SpeedConcurrency int    `json:"speed_concurrency"`
}

// RoutingSettings controls high-level Xray routing mode and domain matching strategy.
type RoutingSettings struct {
	Mode           string `json:"mode"`
	DomainStrategy string `json:"domain_strategy"`
}

// CoreSettings controls Xray and companion Aether subprocess logging, crash recovery, loopback ports,
// and protocol-wide transport defaults (such as Hysteria2 global max bandwidth).
type CoreSettings struct {
	LogLevel            string `json:"log_level"`
	AutoRestart         bool   `json:"auto_restart"`
	AccessLogStream     bool   `json:"access_log_stream"`
	AetherListenPort     int    `json:"aether_listen_port"`
	PsiphonListenPort    int    `json:"psiphon_listen_port"`
	HysteriaListenPort   int    `json:"hysteria_listen_port"`
	DNSTunnelListenPort  int    `json:"dnstunnel_listen_port"`
	FirefoxVPNListenPort int    `json:"firefoxvpn_listen_port"`
	HysteriaDefaultCore string `json:"hysteria_default_core"`
	HysteriaUpMbps      int    `json:"hysteria_up_mbps"`
	HysteriaDownMbps    int    `json:"hysteria_down_mbps"`
}

// FragmentSettings controls TLS ClientHello fragmentation for censorship circumvention.
type FragmentSettings struct {
	Enabled  bool   `json:"enabled"`
	Packets  string `json:"packets"`
	Length   string `json:"length"`
	Interval string `json:"interval"`
}

// MuxSettings controls Xray connection multiplexing defaults.
type MuxSettings struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int    `json:"concurrency"`
	XudpConcurrency int    `json:"xudp_concurrency"`
	XudpProxyUDP443 string `json:"xudp_proxy_udp443"`
}

// DNSSettings configures remote and direct DNS resolvers, static hosts, and FakeDNS inside Xray.
type DNSSettings struct {
	RemoteServers []string          `json:"remote_servers"`
	DirectServers []string          `json:"direct_servers"`
	QueryStrategy string            `json:"query_strategy"`
	Hosts         map[string]string `json:"hosts,omitempty"`
	FakeDNS       bool              `json:"fakedns"`
	FakeDNSPool   string            `json:"fakedns_pool"`
}

// FailoverSettings configures automatic health monitoring and server switching.
type FailoverSettings struct {
	Enabled       bool `json:"enabled"`
	IntervalSec   int  `json:"interval_sec"`
	FailThreshold int  `json:"fail_threshold"`
	CooldownSec   int  `json:"cooldown_sec"`
}

// TUNSettings configures native TUN mode across Linux, Windows, and macOS.
type TUNSettings struct {
	Enabled       bool   `json:"enabled"`
	InterfaceName string `json:"interface_name"`
	Address       string `json:"address"`
	MTU           int    `json:"mtu"`
	AutoRoute     bool   `json:"auto_route"`
	StrictRoute   bool   `json:"strict_route"`
	SOFMark       int    `json:"so_mark"`
	RouteTable    int    `json:"route_table"`
	DNSHijack     bool   `json:"dns_hijack"`
	Stack         string `json:"stack"`
	WFPBlockLeak  bool   `json:"wfp_block_leak"`
	EnableIPv6    bool   `json:"enable_ipv6"`
}

// AppSettings aggregates all configurable subsystems persisted in SQLite.
type AppSettings struct {
	Inbounds InboundSettings  `json:"inbounds"`
	Geo      GeoSettings      `json:"geo"`
	Test     TestSettings     `json:"test"`
	Routing  RoutingSettings  `json:"routing"`
	Core     CoreSettings     `json:"core"`
	Fragment FragmentSettings `json:"fragment"`
	Mux      MuxSettings      `json:"mux"`
	DNS      DNSSettings      `json:"dns"`
	Failover FailoverSettings `json:"failover"`
	TUN      TUNSettings      `json:"tun"`
}

// DefaultSettings returns the initial production-ready defaults for c2ray.
func DefaultSettings() AppSettings {
	return AppSettings{
		Inbounds: InboundSettings{
			SocksPort:         1088,
			SocksUDP:          true,
			SocksAuth:         false,
			SocksUsername:     "",
			SocksPassword:     "",
			SocksUDPAddress:   "",
			HTTPPort:          1089,
			AllowLAN:          true,
			SniffingEnabled:   true,
			SniffingRouteOnly: false,
		},
		Geo: GeoSettings{
			Source:          "chocolate4u/Iran-v2ray-rules",
			GeoIPURL:        "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat",
			GeoSiteURL:      "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat",
			AutoUpdateHours: 168,
		},
		Test: TestSettings{
			RealDelayURL:     "https://www.gstatic.com/generate_204",
			SpeedTestURL:     "https://speed.cloudflare.com/__down?bytes=25000000",
			TimeoutSec:       5,
			SpeedTimeoutSec:  20,
			DelayConcurrency: 20,
			SpeedConcurrency: 1,
		},
		Routing: RoutingSettings{
			Mode:           "rule",
			DomainStrategy: "IPIfNonMatch",
		},
		Core: CoreSettings{
			LogLevel:            "warning",
			AutoRestart:         true,
			AetherListenPort:     1819,
			PsiphonListenPort:    1821,
			HysteriaListenPort:   1829,
			DNSTunnelListenPort:  1839,
			FirefoxVPNListenPort: 1849,
			HysteriaDefaultCore: "xray",
		},
		Fragment: FragmentSettings{
			Enabled:  false,
			Packets:  "tlshello",
			Length:   "100-200",
			Interval: "10-20",
		},
		Mux: MuxSettings{
			Enabled:         false,
			Concurrency:     8,
			XudpConcurrency: 16,
			XudpProxyUDP443: "reject",
		},
		DNS: DNSSettings{
			RemoteServers: []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
			DirectServers: []string{"223.5.5.5", "1.1.1.1"},
			QueryStrategy: "UseIP",
			Hosts:         map[string]string{},
			FakeDNS:       false,
			FakeDNSPool:   "198.18.0.0/15",
		},
		Failover: FailoverSettings{
			Enabled:       false,
			IntervalSec:   30,
			FailThreshold: 3,
			CooldownSec:   60,
		},
		TUN: TUNSettings{
			Enabled:       false,
			InterfaceName: "c2ray0",
			Address:       "172.19.0.1/30",
			MTU:           1500,
			AutoRoute:     true,
			StrictRoute:   false,
			SOFMark:       255,
			RouteTable:    100,
			DNSHijack:     true,
			Stack:         "system",
			WFPBlockLeak:  true,
			EnableIPv6:    false,
		},
	}
}
