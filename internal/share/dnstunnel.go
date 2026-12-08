package share

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"c2ray/internal/dnstunnel"
	"c2ray/internal/model"
)

type dnsProfileLinkPayload struct {
	Schema  string               `json:"schema"`
	Version int                  `json:"version"`
	Profile dnsProfileLinkObject `json:"profile"`
}

type dnsProfileLinkObject struct {
	Name           string                  `json:"name"`
	Server         dnsProfileLinkServer    `json:"server"`
	Resolvers      []string                `json:"resolvers,omitempty"`
	CottenSettings *dnsProfileCottenJSON   `json:"cottenSettings,omitempty"`
	SoarSettings   *dnsProfileSoarJSON     `json:"soarSettings,omitempty"`
}

type dnsProfileLinkServer struct {
	Domain           string `json:"domain"`
	EncryptionKey    string `json:"encryption_key,omitempty"`
	EncryptionMethod int    `json:"encryption_method,omitempty"`
	PublicKey        string `json:"public_key,omitempty"`
}

type dnsProfileCottenJSON struct {
	TunnelMode        string                    `json:"tunnelMode,omitempty"`
	ConfigPreset      string                    `json:"configPreset,omitempty"`
	TransportMode     string                    `json:"transportMode,omitempty"`
	DeliveryMode      string                    `json:"deliveryMode,omitempty"`
	QNameMode         string                    `json:"qnameMode,omitempty"`
	IPMode            string                    `json:"ipMode,omitempty"`
	QueryRateLimit    string                    `json:"queryRateLimit,omitempty"`
	QueryRateScope    string                    `json:"queryRateScope,omitempty"`
	CottenMaxOptions  *dnsProfileCottenMaxJSON  `json:"cottenMaxOptions,omitempty"`
}

type dnsProfileCottenMaxJSON struct {
	TrafficProfile       string   `json:"trafficProfile,omitempty"`
	LowReductionPct      int      `json:"lowReductionPct,omitempty"`
	FECDownloadEnabled   bool     `json:"fecDownloadEnabled,omitempty"`
	FECDataShards        int      `json:"fecDataShards,omitempty"`
	FECParityShards      int      `json:"fecParityShards,omitempty"`
	DNSPaddingBlockSize  int      `json:"dnsPaddingBlockSize,omitempty"`
	QNameLabelJitter     bool     `json:"qnameLabelJitter,omitempty"`
	HoldMs               int      `json:"holdMs,omitempty"`
	MaxInflight          int      `json:"maxInflight,omitempty"`
	DiscoveryEnabled     *bool    `json:"discoveryEnabled,omitempty"`
	DiscoveryCountry     string   `json:"discoveryCountry,omitempty"`
	DiscoveryWant        int      `json:"discoveryWant,omitempty"`
	DiscoveryConcurrency int      `json:"discoveryConcurrency,omitempty"`
	DiscoveryPaceMs      int      `json:"discoveryPaceMs,omitempty"`
	StandbyDomains       []string `json:"standbyDomains,omitempty"`
}

type dnsProfileSoarJSON struct {
	Transport            string `json:"transport,omitempty"`
	Discovery            *bool  `json:"discovery,omitempty"`
	Country              string `json:"country,omitempty"`
	DiscoveryWant        int    `json:"discoveryWant,omitempty"`
	DiscoveryConcurrency int    `json:"discoveryConcurrency,omitempty"`
	DiscoveryPaceMs      int    `json:"discoveryPaceMs,omitempty"`
	SafeQName            int    `json:"safeQName,omitempty"`
	MaxQName             int    `json:"maxQName,omitempty"`
	MaxAnswer            int    `json:"maxAnswer,omitempty"`
	HoldMs               int    `json:"holdMs,omitempty"`
	MaxInflight          int    `json:"maxInflight,omitempty"`
	MaxPathWindow        int    `json:"maxPathWindow,omitempty"`
	MaxStreams           int    `json:"maxStreams,omitempty"`
	StreamWindowKiB      int    `json:"streamWindowKiB,omitempty"`
	SendBufferKiB        int    `json:"sendBufferKiB,omitempty"`
	SessionIdleSeconds   int    `json:"sessionIdleSeconds,omitempty"`
	DialTimeoutSeconds   int    `json:"dialTimeoutSeconds,omitempty"`
}

func parseDNSTunnelLink(raw string, engine string) (model.Profile, error) {
	idx := strings.Index(raw, "://")
	if idx <= 0 {
		return model.Profile{}, fmt.Errorf("invalid DNS tunnel URI")
	}
	payloadStr := strings.TrimSpace(raw[idx+3:])
	if fragIdx := strings.IndexByte(payloadStr, '#'); fragIdx >= 0 {
		payloadStr = payloadStr[:fragIdx]
	}
	if payloadStr == "" {
		return model.Profile{}, fmt.Errorf("empty %s payload", engine)
	}

	decoded, err := decodeBase64Flexible(payloadStr)
	if err != nil {
		return model.Profile{}, fmt.Errorf("decode %s link: %w", engine, err)
	}

	var doc dnsProfileLinkPayload
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return model.Profile{}, fmt.Errorf("parse %s JSON: %w", engine, err)
	}

	var domains []string
	for _, part := range strings.Split(doc.Profile.Server.Domain, ",") {
		d := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(part), "."))
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return model.Profile{}, fmt.Errorf("%s link missing server domain", engine)
	}

	encKey := strings.TrimSpace(doc.Profile.Server.EncryptionKey)
	if engine == dnstunnel.EngineSoar && strings.TrimSpace(doc.Profile.Server.PublicKey) != "" {
		encKey = strings.TrimSpace(doc.Profile.Server.PublicKey)
	}

	remark := strings.TrimSpace(doc.Profile.Name)
	if remark == "" {
		remark = domains[0]
	}

	cfg := &model.DNSTunnelProfileConfig{
		Engine:           dnstunnel.NormalizeEngine(engine),
		Domains:          domains,
		EncryptionKey:    encKey,
		EncryptionMethod: doc.Profile.Server.EncryptionMethod,
		Resolvers:        dnstunnel.NormalizeResolverList(doc.Profile.Resolvers),
		StartupMode:      "resolvers",
	}

	if doc.Profile.CottenSettings != nil {
		cs := doc.Profile.CottenSettings
		cfg.Engine = dnstunnel.EngineCottenDNS
		cfg.Cotten = &model.CottenDNSConfig{
			TunnelMode:     cs.TunnelMode,
			ConfigPreset:   cs.ConfigPreset,
			TransportMode:  cs.TransportMode,
			DeliveryMode:   cs.DeliveryMode,
			QNameMode:      cs.QNameMode,
			IPMode:         cs.IPMode,
			QueryRateLimit: cs.QueryRateLimit,
			QueryRateScope: cs.QueryRateScope,
		}
		if cs.CottenMaxOptions != nil {
			cm := cs.CottenMaxOptions
			cfg.StandbyDomains = cm.StandbyDomains
			cfg.CottenMax = &model.CottenMaxConfig{
				TrafficProfile:       cm.TrafficProfile,
				LowReductionPct:      cm.LowReductionPct,
				FECDownloadEnabled:   cm.FECDownloadEnabled,
				FECDataShards:        cm.FECDataShards,
				FECParityShards:      cm.FECParityShards,
				DNSPaddingBlockSize:  cm.DNSPaddingBlockSize,
				QNameLabelJitter:     cm.QNameLabelJitter,
				HoldMs:               cm.HoldMs,
				MaxInflight:          cm.MaxInflight,
				DiscoveryEnabled:     cm.DiscoveryEnabled,
				DiscoveryCountry:     cm.DiscoveryCountry,
				DiscoveryWant:        cm.DiscoveryWant,
				DiscoveryConcurrency: cm.DiscoveryConcurrency,
				DiscoveryPaceMs:      cm.DiscoveryPaceMs,
			}
		}
	}

	if doc.Profile.SoarSettings != nil || cfg.Engine == dnstunnel.EngineSoar {
		cfg.Engine = dnstunnel.EngineSoar
		if ss := doc.Profile.SoarSettings; ss != nil {
			cfg.Soar = &model.SoarConfig{
				Transport:            ss.Transport,
				Discovery:            ss.Discovery,
				Country:              ss.Country,
				DiscoveryWant:        ss.DiscoveryWant,
				DiscoveryConcurrency: ss.DiscoveryConcurrency,
				DiscoveryPaceMs:      ss.DiscoveryPaceMs,
				SafeQName:            ss.SafeQName,
				MaxQName:             ss.MaxQName,
				MaxAnswer:            ss.MaxAnswer,
				HoldMs:               ss.HoldMs,
				MaxInflight:          ss.MaxInflight,
				MaxPathWindow:        ss.MaxPathWindow,
				MaxStreams:           ss.MaxStreams,
				StreamWindowKiB:      ss.StreamWindowKiB,
				SendBufferKiB:        ss.SendBufferKiB,
				SessionIdleSeconds:   ss.SessionIdleSeconds,
				DialTimeoutSeconds:   ss.DialTimeoutSeconds,
			}
		}
	}

	return model.Profile{
		Remark:   remark,
		Protocol: "dnstunnel",
		Address:  domains[0],
		Port:     53,
		Network:  "udp",
		Settings: model.ProfileSettings{
			DNSTunnel: cfg,
		},
	}, nil
}

func serializeDNSTunnel(p model.Profile) (string, error) {
	if p.Settings.DNSTunnel == nil {
		return "", fmt.Errorf("missing dnstunnel settings")
	}
	cfg := p.Settings.DNSTunnel
	engine := dnstunnel.NormalizeEngine(cfg.Engine)

	domains := cfg.Domains
	if len(domains) == 0 && p.Address != "" {
		domains = []string{p.Address}
	}
	if len(domains) == 0 {
		return "", fmt.Errorf("missing dnstunnel domain")
	}

	name := strings.TrimSpace(p.Remark)
	if name == "" {
		name = domains[0]
	}

	doc := dnsProfileLinkPayload{
		Schema:  "whitedns.profile",
		Version: 1,
		Profile: dnsProfileLinkObject{
			Name:      name,
			Resolvers: cfg.Resolvers,
			Server: dnsProfileLinkServer{
				Domain: strings.Join(domains, ", "),
			},
		},
	}

	var scheme string
	switch engine {
	case dnstunnel.EngineSoar:
		scheme = "soar"
		doc.Profile.Server.PublicKey = cfg.EncryptionKey
		if cfg.Soar != nil {
			s := cfg.Soar
			doc.Profile.SoarSettings = &dnsProfileSoarJSON{
				Transport:            s.Transport,
				Discovery:            s.Discovery,
				Country:              s.Country,
				DiscoveryWant:        s.DiscoveryWant,
				DiscoveryConcurrency: s.DiscoveryConcurrency,
				DiscoveryPaceMs:      s.DiscoveryPaceMs,
				SafeQName:            s.SafeQName,
				MaxQName:             s.MaxQName,
				MaxAnswer:            s.MaxAnswer,
				HoldMs:               s.HoldMs,
				MaxInflight:          s.MaxInflight,
				MaxPathWindow:        s.MaxPathWindow,
				MaxStreams:           s.MaxStreams,
				StreamWindowKiB:      s.StreamWindowKiB,
				SendBufferKiB:        s.SendBufferKiB,
				SessionIdleSeconds:   s.SessionIdleSeconds,
				DialTimeoutSeconds:   s.DialTimeoutSeconds,
			}
		}
	case dnstunnel.EngineCottenDNS:
		scheme = "cottendns"
		doc.Profile.Server.EncryptionKey = cfg.EncryptionKey
		doc.Profile.Server.EncryptionMethod = cfg.EncryptionMethod
		if cfg.Cotten != nil || cfg.CottenMax != nil || len(cfg.StandbyDomains) > 0 {
			cs := &dnsProfileCottenJSON{}
			if cfg.Cotten != nil {
				cs.TunnelMode = cfg.Cotten.TunnelMode
				cs.ConfigPreset = cfg.Cotten.ConfigPreset
				cs.TransportMode = cfg.Cotten.TransportMode
				cs.DeliveryMode = cfg.Cotten.DeliveryMode
				cs.QNameMode = cfg.Cotten.QNameMode
				cs.IPMode = cfg.Cotten.IPMode
				cs.QueryRateLimit = cfg.Cotten.QueryRateLimit
				cs.QueryRateScope = cfg.Cotten.QueryRateScope
			}
			if cfg.CottenMax != nil || len(cfg.StandbyDomains) > 0 {
				cmOut := &dnsProfileCottenMaxJSON{
					StandbyDomains: cfg.StandbyDomains,
				}
				if cfg.CottenMax != nil {
					cm := cfg.CottenMax
					cmOut.TrafficProfile = cm.TrafficProfile
					cmOut.LowReductionPct = cm.LowReductionPct
					cmOut.FECDownloadEnabled = cm.FECDownloadEnabled
					cmOut.FECDataShards = cm.FECDataShards
					cmOut.FECParityShards = cm.FECParityShards
					cmOut.DNSPaddingBlockSize = cm.DNSPaddingBlockSize
					cmOut.QNameLabelJitter = cm.QNameLabelJitter
					cmOut.HoldMs = cm.HoldMs
					cmOut.MaxInflight = cm.MaxInflight
					cmOut.DiscoveryEnabled = cm.DiscoveryEnabled
					cmOut.DiscoveryCountry = cm.DiscoveryCountry
					cmOut.DiscoveryWant = cm.DiscoveryWant
					cmOut.DiscoveryConcurrency = cm.DiscoveryConcurrency
					cmOut.DiscoveryPaceMs = cm.DiscoveryPaceMs
				}
				cs.CottenMaxOptions = cmOut
			}
			doc.Profile.CottenSettings = cs
		}
	case dnstunnel.EngineStormDNS:
		scheme = "stormdns"
		doc.Profile.Server.EncryptionKey = cfg.EncryptionKey
		doc.Profile.Server.EncryptionMethod = cfg.EncryptionMethod
	default:
		scheme = "masterdns"
		doc.Profile.Server.EncryptionKey = cfg.EncryptionKey
		doc.Profile.Server.EncryptionMethod = cfg.EncryptionMethod
	}

	b, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(b)
	return scheme + "://" + encoded, nil
}
