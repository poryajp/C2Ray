package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"c2ray/internal/model"
	"c2ray/internal/tun"
)

// GenerateOptions specifies runtime generation parameters outside AppSettings.
type GenerateOptions struct {
	APIPort                int
	AetherPort             int
	AetherUpstreamPort     int
	PsiphonPort            int
	PsiphonUpstreamPort    int
	HysteriaPort           int
	DNSTunnelPort          int
	FirefoxVPNPort         int
	FirefoxVPNUpstreamPort int
	TUNBypassPort          int
	AssetsDir              string
	TestOnly               bool
	TargetOS               string
	TUNInterfaceOverride   string
	TUNPhysicalInterface   string
	Balancer               *model.BalancerGroup
	BalancerMembers      []model.Profile
	AllProfiles          map[int64]model.Profile
	ExtraInbounds        []model.ExtraInbound
}

type outboundBypass struct {
	soMark      int
	iface       string
	dialerProxy string
}

// FindActiveAetherProfile scans the active profile (or balancer members, relay hops, and enabled pinned inbounds)
// to locate an Aether profile that requires the companion Aether subprocess. If that Aether profile itself chains
// over an upstream Xray server via dialer_proxy_id, that upstream profile is returned as the second value.
func FindActiveAetherProfile(p model.Profile, opts GenerateOptions) (*model.Profile, *model.Profile) {
	checkChain := func(root model.Profile) (*model.Profile, *model.Profile) {
		if root.IsCustom || root.Protocol == "" {
			return nil, nil
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if strings.EqualFold(cur.Protocol, "aether") {
				aCopy := cur
				var upstream *model.Profile
				if cur.Settings.DialerProxyID != nil && *cur.Settings.DialerProxyID > 0 {
					if up, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]; ok && !up.IsCustom && !strings.EqualFold(up.Protocol, "aether") && up.ID != cur.ID {
						upCopy := up
						upstream = &upCopy
					}
				}
				return &aCopy, upstream
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
		return nil, nil
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			if a, u := checkChain(m); a != nil {
				return a, u
			}
		}
	} else {
		if a, u := checkChain(p); a != nil {
			return a, u
		}
	}

	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			if a, u := checkChain(target); a != nil {
				return a, u
			}
		}
	}
	return nil, nil
}

// FindActiveDNSTunnelProfile scans the active profile (or balancer members, relay hops, and enabled pinned inbounds)
// to locate a DNS tunnel profile that requires the companion DNS tunnel manager.
func FindActiveDNSTunnelProfile(p model.Profile, opts GenerateOptions) *model.Profile {
	checkChain := func(root model.Profile) *model.Profile {
		if root.IsCustom || root.Protocol == "" {
			return nil
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if model.IsDNSTunnelProfile(cur) {
				dCopy := cur
				return &dCopy
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
		return nil
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			if d := checkChain(m); d != nil {
				return d
			}
		}
	} else {
		if d := checkChain(p); d != nil {
			return d
		}
	}

	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			if d := checkChain(target); d != nil {
				return d
			}
		}
	}
	return nil
}

// FindActiveHysteriaProfile scans the active profile (or balancer members, relay hops, and enabled pinned inbounds)
// to locate a native Hysteria 2 profile that requires the companion Hysteria subprocess.
func FindActiveHysteriaProfile(p model.Profile, opts GenerateOptions) *model.Profile {
	checkChain := func(root model.Profile) *model.Profile {
		if root.IsCustom || root.Protocol == "" {
			return nil
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if model.IsNativeHysteriaProfile(cur) {
				hCopy := cur
				return &hCopy
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
		return nil
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			if h := checkChain(m); h != nil {
				return h
			}
		}
	} else {
		if h := checkChain(p); h != nil {
			return h
		}
	}

	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			if h := checkChain(target); h != nil {
				return h
			}
		}
	}
	return nil
}

// FindActivePsiphonProfile scans the active profile (or balancer members, relay hops, and enabled pinned inbounds)
// to locate a standalone Psiphon profile that requires the companion psiphon-tunnel-core subprocess.
// If that Psiphon profile itself chains over an upstream profile via dialer_proxy_id, that upstream profile is returned as the second value.
func FindActivePsiphonProfile(p model.Profile, opts GenerateOptions) (*model.Profile, *model.Profile) {
	checkChain := func(root model.Profile) (*model.Profile, *model.Profile) {
		if root.IsCustom || root.Protocol == "" {
			return nil, nil
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if model.IsPsiphonProtocol(cur.Protocol) {
				pCopy := cur
				var upstream *model.Profile
				if cur.Settings.DialerProxyID != nil && *cur.Settings.DialerProxyID > 0 {
					if up, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]; ok && !up.IsCustom && !model.IsPsiphonProtocol(up.Protocol) && up.ID != cur.ID {
						upCopy := up
						upstream = &upCopy
					}
				}
				return &pCopy, upstream
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
		return nil, nil
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			if ps, u := checkChain(m); ps != nil {
				return ps, u
			}
		}
	} else {
		if ps, u := checkChain(p); ps != nil {
			return ps, u
		}
	}

	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			if ps, u := checkChain(target); ps != nil {
				return ps, u
			}
		}
	}
	return nil, nil
}

// FindActiveFirefoxVPNProfile scans the active profile (or balancer members, relay hops, and enabled pinned inbounds)
// to locate a Firefox VPN profile that requires the companion arman-vpn-core subprocess.
// If that Firefox VPN profile itself chains over an upstream profile via dialer_proxy_id, that upstream profile is returned as the second value.
func FindActiveFirefoxVPNProfile(p model.Profile, opts GenerateOptions) (*model.Profile, *model.Profile) {
	checkChain := func(root model.Profile) (*model.Profile, *model.Profile) {
		if root.IsCustom || root.Protocol == "" {
			return nil, nil
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			if model.IsFirefoxVPNProtocol(cur.Protocol) {
				fCopy := cur
				var upstream *model.Profile
				if cur.Settings.DialerProxyID != nil && *cur.Settings.DialerProxyID > 0 {
					if up, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]; ok && !up.IsCustom && !model.IsFirefoxVPNProtocol(up.Protocol) && up.ID != cur.ID {
						upCopy := up
						upstream = &upCopy
					}
				}
				return &fCopy, upstream
			}
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
		return nil, nil
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			if ff, u := checkChain(m); ff != nil {
				return ff, u
			}
		}
	} else {
		if ff, u := checkChain(p); ff != nil {
			return ff, u
		}
	}

	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			if ff, u := checkChain(target); ff != nil {
				return ff, u
			}
		}
	}
	return nil, nil
}

// BuildOutboundChain constructs the target outbound plus any upstream relay outbounds referenced via dialer_proxy_id.
// The returned slice always has the primary outbound at index 0, followed by relay hops (cycle-protected up to 4 hops).
func BuildOutboundChain(
	p model.Profile,
	settings model.AppSettings,
	baseTag string,
	allProfiles map[int64]model.Profile,
) ([]map[string]any, error) {
	return buildOutboundChainWithBypass(p, settings, baseTag, allProfiles, runtime.GOOS, outboundBypass{})
}

func buildOutboundChainWithOS(
	p model.Profile,
	settings model.AppSettings,
	baseTag string,
	allProfiles map[int64]model.Profile,
	targetOS string,
) ([]map[string]any, error) {
	return buildOutboundChainWithBypass(p, settings, baseTag, allProfiles, targetOS, outboundBypass{})
}

func buildOutboundChainWithBypass(
	p model.Profile,
	settings model.AppSettings,
	baseTag string,
	allProfiles map[int64]model.Profile,
	targetOS string,
	bypass outboundBypass,
) ([]map[string]any, error) {
	if baseTag == "" {
		baseTag = "proxy"
	}
	visited := map[int64]bool{}
	if p.ID > 0 {
		visited[p.ID] = true
	}

	type hop struct {
		profile model.Profile
		tag     string
	}
	hops := []hop{{profile: p, tag: baseTag}}

	cur := p
	for depth := 0; depth < 4; depth++ {
		// An Aether, native Hysteria, DNS tunnel, Psiphon, or Firefox VPN profile terminates Xray-level dialerProxy chaining,
		// but we still validate UDP-only targets chained over a Psiphon carrier before breaking.
		if strings.EqualFold(cur.Protocol, "aether") || model.IsNativeHysteriaProfile(cur) || model.IsDNSTunnelProfile(cur) || model.IsPsiphonProtocol(cur.Protocol) || model.IsFirefoxVPNProtocol(cur.Protocol) {
			if cur.Settings.DialerProxyID != nil && *cur.Settings.DialerProxyID > 0 {
				if relay, ok := allProfiles[*cur.Settings.DialerProxyID]; ok && model.IsUDPOnlyTarget(cur) && model.IsPsiphonCarrier(relay) {
					return nil, fmt.Errorf("profile %q (%s) requires UDP transport and cannot be chained over Psiphon (%q), which only carries TCP", cur.Remark, cur.Protocol, relay.Remark)
				}
			}
			break
		}
		if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
			break
		}
		relayID := *cur.Settings.DialerProxyID
		if visited[relayID] {
			break
		}
		relay, ok := allProfiles[relayID]
		if !ok || relay.IsCustom {
			break
		}
		if model.IsUDPOnlyTarget(cur) && model.IsPsiphonCarrier(relay) {
			return nil, fmt.Errorf("profile %q (%s) requires UDP transport and cannot be chained over Psiphon (%q), which only carries TCP", cur.Remark, cur.Protocol, relay.Remark)
		}
		visited[relayID] = true
		hops = append(hops, hop{
			profile: relay,
			tag:     fmt.Sprintf("dialer-%d", relayID),
		})
		cur = relay
	}

	out := make([]map[string]any, 0, len(hops))
	for idx, h := range hops {
		isOuterHop := idx == len(hops)-1
		hopSettings := settings
		hopBypass := outboundBypass{}
		if isOuterHop {
			hopBypass = bypass
		} else {
			// Inner hops dial through the next relay proxy instead of Fragment/TUN directly.
			hopSettings.Fragment.Enabled = false
			hopSettings.TUN.Enabled = false
		}
		ob, err := buildOutboundWithBypass(h.profile, hopSettings, h.tag, targetOS, hopBypass)
		if err != nil {
			return nil, err
		}
		if !isOuterHop {
			nextTag := hops[idx+1].tag
			stream, ok := ob["streamSettings"].(map[string]any)
			if !ok {
				stream = map[string]any{}
				ob["streamSettings"] = stream
			}
			sockopt, ok := stream["sockopt"].(map[string]any)
			if !ok {
				sockopt = map[string]any{}
				stream["sockopt"] = sockopt
			}
			sockopt["dialerProxy"] = nextTag
		}
		out = append(out, ob)
	}
	return out, nil
}

// BuildOutbound constructs an Xray outbound JSON object for a given profile.
func BuildOutbound(p model.Profile, settings model.AppSettings, tag string) (map[string]any, error) {
	return buildOutboundWithBypass(p, settings, tag, runtime.GOOS, outboundBypass{})
}

func buildOutboundWithBypass(p model.Profile, settings model.AppSettings, tag, targetOS string, bypass outboundBypass) (map[string]any, error) {
	if tag == "" {
		tag = "proxy"
	}

	var out map[string]any
	switch strings.ToLower(p.Protocol) {
	case "vless":
		enc := p.Settings.Encryption
		if enc == "" {
			enc = "none"
		}
		user := map[string]any{
			"id":         p.Settings.UUID,
			"encryption": enc,
		}
		if p.Settings.Flow != "" {
			user["flow"] = p.Settings.Flow
			if p.Settings.TestPre > 0 {
				user["testpre"] = p.Settings.TestPre
			}
			if len(p.Settings.TestSeed) >= 4 {
				user["testseed"] = p.Settings.TestSeed[:4]
			}
		}
		out = map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": p.Address,
						"port":    p.Port,
						"users":   []any{user},
					},
				},
			},
		}
	case "vmess":
		sec := p.Settings.Security
		if sec == "" {
			sec = "auto"
		}
		out = map[string]any{
			"tag":      tag,
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": p.Address,
						"port":    p.Port,
						"users": []any{
							map[string]any{
								"id":       p.Settings.UUID,
								"alterId":  p.Settings.AlterID,
								"security": sec,
							},
						},
					},
				},
			},
		}
	case "trojan":
		out = map[string]any{
			"tag":      tag,
			"protocol": "trojan",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address":  p.Address,
						"port":     p.Port,
						"password": p.Settings.Password,
					},
				},
			},
		}
	case "shadowsocks", "ss":
		method := p.Settings.Method
		if method == "" {
			method = "aes-256-gcm"
		}
		ssServer := map[string]any{
			"address":  p.Address,
			"port":     p.Port,
			"method":   method,
			"password": p.Settings.Password,
		}
		if p.Settings.UOT {
			ssServer["uot"] = true
			if p.Settings.UoTVersion == 1 || p.Settings.UoTVersion == 2 {
				ssServer["UoTVersion"] = p.Settings.UoTVersion
			}
		}
		out = map[string]any{
			"tag":      tag,
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"servers": []any{ssServer},
			},
		}
	case "socks":
		server := map[string]any{
			"address": p.Address,
			"port":    p.Port,
		}
		if p.Settings.Username != "" {
			server["users"] = []any{
				map[string]any{
					"user": p.Settings.Username,
					"pass": p.Settings.Password,
				},
			}
		}
		socksOut := map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{server},
			},
		}
		applyOutboundRootOpts(socksOut, p.Settings.SendThrough, p.Settings.TargetStrategy)
		socksStream, err := buildMinimalStreamSettingsWithBypass(p.Settings.FinalMaskJSON, p.Settings.SockoptJSON, "", false, settings.TUN, targetOS, bypass)
		if err != nil {
			return nil, err
		}
		if len(socksStream) > 0 {
			socksOut["streamSettings"] = socksStream
		}
		return socksOut, nil
	case "http":
		server := map[string]any{
			"address": p.Address,
			"port":    p.Port,
		}
		if p.Settings.Username != "" {
			server["users"] = []any{
				map[string]any{
					"user": p.Settings.Username,
					"pass": p.Settings.Password,
				},
			}
		}
		out = map[string]any{
			"tag":      tag,
			"protocol": "http",
			"settings": map[string]any{
				"servers": []any{server},
			},
		}
	case "wireguard", "wg":
		addrList := p.Settings.WGAddress
		if len(addrList) == 0 {
			addrList = []string{"10.0.0.2/32"}
		}
		mtu := p.Settings.WGMTU
		if mtu <= 0 {
			mtu = 1420
		}
		peer := map[string]any{
			"endpoint":  fmt.Sprintf("%s:%d", p.Address, p.Port),
			"publicKey": p.Settings.WGPublicKey,
		}
		if p.Settings.WGPresharedKey != "" {
			peer["preSharedKey"] = p.Settings.WGPresharedKey
		}
		if len(p.Settings.WGAllowedIPs) > 0 {
			peer["allowedIPs"] = p.Settings.WGAllowedIPs
		}
		if p.Settings.WGKeepAlive > 0 {
			peer["keepAlive"] = p.Settings.WGKeepAlive
		}
		wgSettings := map[string]any{
			"secretKey": p.Settings.WGSecretKey,
			"address":   addrList,
			"peers":     []any{peer},
			"mtu":       mtu,
		}
		if p.Settings.WGNoKernelTun {
			wgSettings["noKernelTun"] = true
		}
		if len(p.Settings.WGReserved) > 0 {
			wgSettings["reserved"] = p.Settings.WGReserved
		}
		if len(p.Settings.WGRemoteDNS) > 0 {
			wgSettings["remoteDNS"] = p.Settings.WGRemoteDNS
		}
		wgOut := map[string]any{
			"tag":      tag,
			"protocol": "wireguard",
			"settings": wgSettings,
		}
		targetStrategy := strings.TrimSpace(p.Settings.TargetStrategy)
		if targetStrategy == "" {
			targetStrategy = strings.TrimSpace(p.Settings.WGDomainStrategy)
		}
		applyOutboundRootOpts(wgOut, p.Settings.SendThrough, targetStrategy)
		wgStream, err := buildMinimalStreamSettingsWithBypass(p.Settings.FinalMaskJSON, p.Settings.SockoptJSON, "", false, settings.TUN, targetOS, bypass)
		if err != nil {
			return nil, err
		}
		if len(wgStream) > 0 {
			wgOut["streamSettings"] = wgStream
		}
		return wgOut, nil
	case "hysteria2", "hy2":
		if model.IsNativeHysteriaProfile(p) {
			hyPort := settings.Core.HysteriaListenPort
			if hyPort <= 0 {
				hyPort = 1829
			}
			ob := map[string]any{
				"tag":      tag,
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []any{
						map[string]any{
							"address": "127.0.0.1",
							"port":    hyPort,
						},
					},
				},
			}
			if !strings.HasPrefix(tag, "dialer-") {
				ob["targetStrategy"] = "ForceIPv4v6"
			}
			return ob, nil
		}
		out = map[string]any{
			"tag":      tag,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"address": p.Address,
				"port":    p.Port,
			},
		}
	case "aether":
		aetherPort := settings.Core.AetherListenPort
		if aetherPort <= 0 {
			aetherPort = 1819
		}
		if p.Settings.Aether != nil && strings.EqualFold(strings.TrimSpace(p.Settings.Aether.PsiphonMode), "chain") {
			aetherPort++
		}
		ob := map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address": "127.0.0.1",
						"port":    aetherPort,
					},
				},
			},
		}
		// Only resolve target domains locally in Xray when Aether is the primary outbound.
		// When Aether is used as a dialer-* relay hop for another Xray server, let Aether
		// resolve the exit server's domain inside WARP to avoid local DNS poisoning / DoH loops.
		if !strings.HasPrefix(tag, "dialer-") {
			ob["targetStrategy"] = "ForceIPv4v6"
		}
		return ob, nil
	case "psiphon":
		psiPort := settings.Core.PsiphonListenPort
		if psiPort <= 0 {
			psiPort = 1821
		}
		// Never set targetStrategy on psiphon SOCKS outbounds: let Psiphon resolve target domains remotely.
		return map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address": "127.0.0.1",
						"port":    psiPort,
					},
				},
			},
		}, nil
	case "dnstunnel", "dns-tunnel":
		dnsPort := settings.Core.DNSTunnelListenPort
		if dnsPort <= 0 {
			dnsPort = 1839
		}
		// Never set targetStrategy on dnstunnel SOCKS outbounds: let the remote DNS tunnel
		// server resolve target domains without local DNS poisoning or firewall blocks.
		return map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address": "127.0.0.1",
						"port":    dnsPort,
					},
				},
			},
		}, nil
	case "firefoxvpn", "ffvpn", "armanvpn":
		ffPort := settings.Core.FirefoxVPNListenPort
		if ffPort <= 0 {
			ffPort = 1849
		}
		// Never set targetStrategy on firefoxvpn SOCKS outbounds: let Mozilla's exit resolve target domains remotely.
		return map[string]any{
			"tag":      tag,
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address": "127.0.0.1",
						"port":    ffPort,
					},
				},
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", p.Protocol)
	}

	applyOutboundRootOpts(out, p.Settings.SendThrough, p.Settings.TargetStrategy)

	stream, err := buildStreamSettingsWithBypass(p, settings, targetOS, bypass)
	if err != nil {
		return nil, err
	}
	if len(stream) > 0 {
		out["streamSettings"] = stream
	}

	// XTLS Vision, XHTTP (uses xmux), and Hysteria2 cannot use global Mux in Xray.
	if settings.Mux.Enabled && !shouldSkipMux(p) {
		mux := map[string]any{
			"enabled":     true,
			"concurrency": settings.Mux.Concurrency,
		}
		if settings.Mux.XudpConcurrency > 0 {
			mux["xudpConcurrency"] = settings.Mux.XudpConcurrency
		}
		if settings.Mux.XudpProxyUDP443 != "" {
			mux["xudpProxyUDP443"] = settings.Mux.XudpProxyUDP443
		}
		out["mux"] = mux
	}

	return out, nil
}

func applyOutboundRootOpts(out map[string]any, sendThrough, targetStrategy string) {
	if st := strings.TrimSpace(sendThrough); st != "" {
		out["sendThrough"] = st
	}
	if ts := strings.TrimSpace(targetStrategy); ts != "" {
		out["targetStrategy"] = ts
	}
}

func buildMinimalStreamSettingsWithBypass(finalMaskJSON, sockoptJSON, dialMode string, fragmentEnabled bool, tunCfg model.TUNSettings, targetOS string, bypass outboundBypass) (map[string]any, error) {
	stream := map[string]any{}
	if strings.TrimSpace(finalMaskJSON) != "" {
		var fm any
		if err := json.Unmarshal([]byte(finalMaskJSON), &fm); err != nil {
			return nil, fmt.Errorf("invalid finalmask JSON: %w", err)
		}
		stream["finalmask"] = fm
	}
	sockopt, err := buildSockoptWithBypass(sockoptJSON, dialMode, fragmentEnabled, tunCfg, targetOS, bypass)
	if err != nil {
		return nil, err
	}
	if len(sockopt) > 0 {
		stream["sockopt"] = sockopt
	}
	return stream, nil
}

func shouldSkipMux(p model.Profile) bool {
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto == "hysteria2" || proto == "hy2" || proto == "wireguard" || proto == "wg" || proto == "aether" || proto == "dnstunnel" || proto == "dns-tunnel" || proto == "psiphon" || proto == "firefoxvpn" || proto == "ffvpn" || proto == "armanvpn" {
		return true
	}
	if proto == "vless" && strings.Contains(strings.ToLower(p.Settings.Flow), "vision") {
		return true
	}
	netName := strings.ToLower(strings.TrimSpace(p.Settings.Network))
	if netName == "" {
		netName = strings.ToLower(strings.TrimSpace(p.Network))
	}
	return netName == "xhttp" || netName == "splithttp"
}

func buildSockoptWithBypass(rawJSON, dialMode string, fragmentEnabled bool, tunCfg model.TUNSettings, targetOS string, bypass outboundBypass) (map[string]any, error) {
	sockopt := map[string]any{}
	if strings.TrimSpace(rawJSON) != "" {
		if err := json.Unmarshal([]byte(rawJSON), &sockopt); err != nil {
			return nil, fmt.Errorf("invalid sockopt JSON: %w", err)
		}
	}
	dm := strings.TrimSpace(dialMode)
	if dm != "" {
		if err := ValidateDialMode(dm); err != nil {
			return nil, err
		}
		sockopt["dialMode"] = dm
	}
	if fragmentEnabled && !IsDecoy222DialMode(dm) {
		if _, exists := sockopt["dialerProxy"]; !exists {
			sockopt["dialerProxy"] = "fragment"
		}
	}
	if strings.EqualFold(targetOS, "linux") {
		mark := bypass.soMark
		if mark <= 0 && tunCfg.Enabled && tunCfg.SOFMark > 0 {
			mark = tunCfg.SOFMark
		}
		if mark > 0 {
			sockopt["mark"] = mark
		}
	} else {
		if bypass.iface != "" {
			if _, exists := sockopt["interface"]; !exists {
				sockopt["interface"] = bypass.iface
			}
		} else if bypass.dialerProxy != "" {
			if _, exists := sockopt["dialerProxy"]; !exists {
				sockopt["dialerProxy"] = bypass.dialerProxy
			}
		}
	}
	return sockopt, nil
}

func buildStreamSettingsWithBypass(p model.Profile, settings model.AppSettings, targetOS string, bypass outboundBypass) (map[string]any, error) {
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	network := strings.ToLower(strings.TrimSpace(p.Settings.Network))
	if network == "" {
		network = strings.ToLower(strings.TrimSpace(p.Network))
	}
	if proto == "hysteria2" || proto == "hy2" {
		network = "hysteria"
	} else if proto == "http" {
		network = "tcp"
	} else if network == "splithttp" {
		network = "xhttp"
	} else if network == "" {
		network = "tcp"
	}

	tlsMode := strings.ToLower(strings.TrimSpace(p.Settings.TLS))
	if tlsMode == "" {
		tlsMode = strings.ToLower(strings.TrimSpace(p.Security))
	}
	if proto == "hysteria2" || proto == "hy2" {
		tlsMode = "tls"
	} else if network == "kcp" {
		// mKCP runs over UDP and does not support TLS or REALITY in Xray-core.
		tlsMode = "none"
	} else if proto == "http" && tlsMode == "reality" {
		tlsMode = "tls"
	}
	if tlsMode == "" {
		tlsMode = "none"
	}

	// For plain HTTP proxy without TLS, omit redundant tcp/none boilerplate unless sockopt/finalmask exist.
	if proto == "http" && tlsMode == "none" {
		return buildMinimalStreamSettingsWithBypass(p.Settings.FinalMaskJSON, p.Settings.SockoptJSON, "", settings.Fragment.Enabled, settings.TUN, targetOS, bypass)
	}

	stream := map[string]any{
		"network":  network,
		"security": tlsMode,
	}

	switch network {
	case "ws":
		ws := map[string]any{}
		if p.Settings.Path != "" {
			ws["path"] = p.Settings.Path
		}
		if p.Settings.Host != "" {
			ws["host"] = p.Settings.Host
		}
		if p.Settings.WSHeartbeat > 0 {
			ws["heartbeatPeriod"] = p.Settings.WSHeartbeat
		}
		stream["wsSettings"] = ws
	case "grpc":
		grpcCfg := map[string]any{}
		if p.Settings.ServiceName != "" {
			grpcCfg["serviceName"] = p.Settings.ServiceName
		}
		if p.Settings.Authority != "" {
			grpcCfg["authority"] = p.Settings.Authority
		}
		if p.Settings.Mode == "multi" {
			grpcCfg["multiMode"] = true
		}
		if p.Settings.GRPCIdleTimeout > 0 {
			grpcCfg["idle_timeout"] = p.Settings.GRPCIdleTimeout
		}
		if p.Settings.GRPCHealthCheckTimeout > 0 {
			grpcCfg["health_check_timeout"] = p.Settings.GRPCHealthCheckTimeout
		}
		if p.Settings.GRPCPermitWithoutStream {
			grpcCfg["permit_without_stream"] = true
		}
		if p.Settings.GRPCInitialWindowsSize > 0 {
			grpcCfg["initial_windows_size"] = p.Settings.GRPCInitialWindowsSize
		}
		if p.Settings.GRPCUserAgent != "" {
			grpcCfg["user_agent"] = p.Settings.GRPCUserAgent
		}
		stream["grpcSettings"] = grpcCfg
	case "httpupgrade":
		hu := map[string]any{}
		if p.Settings.Path != "" {
			hu["path"] = p.Settings.Path
		}
		if p.Settings.Host != "" {
			hu["host"] = p.Settings.Host
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		xhttp := map[string]any{}
		if p.Settings.Path != "" {
			xhttp["path"] = p.Settings.Path
		}
		if p.Settings.Host != "" {
			xhttp["host"] = p.Settings.Host
		}
		if p.Settings.Mode != "" {
			xhttp["mode"] = p.Settings.Mode
		}
		if p.Settings.XHTTPNoGRPCHeader {
			xhttp["noGRPCHeader"] = true
		}
		if p.Settings.XHTTPNoSSEHeader {
			xhttp["noSSEHeader"] = true
		}
		if p.Settings.XHTTPPaddingBytes != "" {
			xhttp["xPaddingBytes"] = p.Settings.XHTTPPaddingBytes
		}
		if p.Settings.XHTTPScMaxEachPostBytes != "" {
			xhttp["scMaxEachPostBytes"] = p.Settings.XHTTPScMaxEachPostBytes
		}
		if p.Settings.XHTTPScMinPostsIntervalMs != "" {
			xhttp["scMinPostsIntervalMs"] = p.Settings.XHTTPScMinPostsIntervalMs
		}
		if strings.TrimSpace(p.Settings.ExtraJSON) != "" {
			var extra map[string]any
			if err := json.Unmarshal([]byte(p.Settings.ExtraJSON), &extra); err != nil {
				return nil, fmt.Errorf("invalid xhttp extra JSON: %w", err)
			}
			if len(extra) > 0 {
				xhttp["extra"] = extra
			}
		}
		if strings.TrimSpace(p.Settings.XHTTPRawJSON) != "" {
			var rawXHTTP map[string]any
			if err := json.Unmarshal([]byte(p.Settings.XHTTPRawJSON), &rawXHTTP); err != nil {
				return nil, fmt.Errorf("invalid xhttp raw JSON: %w", err)
			}
			for k, v := range rawXHTTP {
				xhttp[k] = v
			}
		}
		stream["xhttpSettings"] = xhttp
	case "kcp":
		kcp := map[string]any{}
		if p.Settings.KCPMTU > 0 {
			kcp["mtu"] = p.Settings.KCPMTU
		}
		if p.Settings.KCPTTI > 0 {
			kcp["tti"] = p.Settings.KCPTTI
		}
		if p.Settings.KCPUplink > 0 {
			kcp["uplinkCapacity"] = p.Settings.KCPUplink
		}
		if p.Settings.KCPDownlink > 0 {
			kcp["downlinkCapacity"] = p.Settings.KCPDownlink
		}
		if p.Settings.KCPCwndMultiplier > 0 {
			kcp["cwndMultiplier"] = p.Settings.KCPCwndMultiplier
		}
		if p.Settings.KCPMaxSendingWindow > 0 {
			kcp["maxSendingWindow"] = p.Settings.KCPMaxSendingWindow
		}
		if p.Settings.HeaderType != "" && p.Settings.HeaderType != "none" {
			kcp["header"] = map[string]any{"type": p.Settings.HeaderType}
		}
		seed := p.Settings.Seed
		if seed == "" {
			seed = p.Settings.Path
		}
		if seed != "" {
			kcp["seed"] = seed
		}
		stream["kcpSettings"] = kcp
	case "hysteria":
		hyCfg := map[string]any{
			"version": 2,
			"auth":    p.Settings.Password,
		}
		if p.Settings.HyUDPIdleTimeout >= 2 {
			hyCfg["udpIdleTimeout"] = p.Settings.HyUDPIdleTimeout
		}
		stream["hysteriaSettings"] = hyCfg
	case "tcp", "raw":
		if p.Settings.HeaderType == "http" {
			headers := map[string]any{}
			if p.Settings.Host != "" {
				headers["Host"] = strings.Split(p.Settings.Host, ",")
			}
			pathVal := "/"
			if p.Settings.Path != "" {
				pathVal = p.Settings.Path
			}
			headerCfg := map[string]any{
				"header": map[string]any{
					"type": "http",
					"request": map[string]any{
						"path":    []string{pathVal},
						"headers": headers,
					},
				},
			}
			if network == "raw" {
				stream["rawSettings"] = headerCfg
			} else {
				stream["tcpSettings"] = headerCfg
			}
		}
	}

	switch tlsMode {
	case "tls":
		tlsCfg := map[string]any{}
		if p.Settings.SNI != "" {
			tlsCfg["serverName"] = p.Settings.SNI
		}
		if fp := strings.TrimSpace(p.Settings.Fingerprint); fp != "" && !strings.EqualFold(fp, "none") {
			tlsCfg["fingerprint"] = fp
		}
		if len(p.Settings.ALPN) > 0 {
			tlsCfg["alpn"] = p.Settings.ALPN
		} else if proto == "hysteria2" || proto == "hy2" {
			tlsCfg["alpn"] = []string{"h3"}
		}
		if p.Settings.TLSMinVersion != "" {
			tlsCfg["minVersion"] = p.Settings.TLSMinVersion
		}
		if p.Settings.TLSMaxVersion != "" {
			tlsCfg["maxVersion"] = p.Settings.TLSMaxVersion
		}
		if p.Settings.AllowInsecure {
			tlsCfg["allowInsecure"] = true
		}
		if p.Settings.ECHConfigList != "" {
			tlsCfg["echConfigList"] = p.Settings.ECHConfigList
		}
		if p.Settings.ECHForceQuery != "" {
			tlsCfg["echForceQuery"] = p.Settings.ECHForceQuery
		}
		if p.Settings.VerifyPeerCertByName != "" {
			tlsCfg["verifyPeerCertByName"] = p.Settings.VerifyPeerCertByName
		}
		if p.Settings.PinnedPeerCertSha256 != "" {
			tlsCfg["pinnedPeerCertSha256"] = p.Settings.PinnedPeerCertSha256
		}
		stream["tlsSettings"] = tlsCfg
	case "reality":
		realityCfg := map[string]any{
			"publicKey": p.Settings.PublicKey,
		}
		if p.Settings.SNI != "" {
			realityCfg["serverName"] = p.Settings.SNI
		}
		fp := strings.TrimSpace(p.Settings.Fingerprint)
		if fp == "" || strings.EqualFold(fp, "none") || strings.EqualFold(fp, "unsafe") {
			fp = "chrome"
		}
		realityCfg["fingerprint"] = fp
		if p.Settings.ShortID != "" {
			realityCfg["shortId"] = p.Settings.ShortID
		}
		if p.Settings.SpiderX != "" {
			realityCfg["spiderX"] = p.Settings.SpiderX
		}
		if p.Settings.MLDSA65Verify != "" {
			realityCfg["mldsa65Verify"] = p.Settings.MLDSA65Verify
		}
		stream["realitySettings"] = realityCfg
	}

	if strings.TrimSpace(p.Settings.FinalMaskJSON) != "" {
		var fm any
		if err := json.Unmarshal([]byte(p.Settings.FinalMaskJSON), &fm); err != nil {
			return nil, fmt.Errorf("invalid finalmask JSON: %w", err)
		}
		stream["finalmask"] = fm
	} else if proto == "hysteria2" || proto == "hy2" {
		hyFM := buildHysteriaFinalMask(p.Settings, settings.Core)
		if len(hyFM) > 0 {
			stream["finalmask"] = hyFM
		}
	}

	dialMode := ""
	if proto == "vless" || proto == "vmess" || proto == "trojan" {
		dialMode = p.Settings.DialMode
	}
	sockopt, err := buildSockoptWithBypass(p.Settings.SockoptJSON, dialMode, settings.Fragment.Enabled, settings.TUN, targetOS, bypass)
	if err != nil {
		return nil, err
	}
	if len(sockopt) > 0 {
		stream["sockopt"] = sockopt
	}

	return stream, nil
}

func buildHysteriaFinalMask(s model.ProfileSettings, coreCfg model.CoreSettings) map[string]any {
	fm := map[string]any{}
	var udpMasks []any
	if strings.EqualFold(s.Obfs, "salamander") && s.ObfsPassword != "" {
		udpMasks = append(udpMasks, map[string]any{
			"type": "salamander",
			"settings": map[string]any{
				"password": s.ObfsPassword,
			},
		})
	}
	if ports := strings.TrimSpace(s.HyUDPHopPorts); ports != "" {
		interval := strings.TrimSpace(s.HyUDPHopInterval)
		if interval == "" {
			interval = "30"
		}
		udpMasks = append(udpMasks, map[string]any{
			"type": "udphop",
			"settings": map[string]any{
				"mode":        "intervalremote",
				"interval":    interval,
				"remotePorts": ports,
			},
		})
	}
	if len(udpMasks) > 0 {
		fm["udp"] = udpMasks
	}

	qp := map[string]any{}
	congestion := strings.ToLower(strings.TrimSpace(s.HyCongestion))
	if congestion != "" {
		qp["congestion"] = congestion
	}

	upMbps := s.UpMbps
	downMbps := s.DownMbps
	// Inherit global Hysteria Max Bandwidth (Up/Down) only when the profile itself
	// did not explicitly lock congestion control to BBR or Reno.
	if congestion != "bbr" && congestion != "reno" {
		if upMbps <= 0 && coreCfg.HysteriaUpMbps > 0 {
			upMbps = coreCfg.HysteriaUpMbps
		}
		if downMbps <= 0 && coreCfg.HysteriaDownMbps > 0 {
			downMbps = coreCfg.HysteriaDownMbps
		}
	}
	if upMbps > 0 {
		qp["brutalUp"] = fmt.Sprintf("%d mbps", upMbps)
	}
	if downMbps > 0 {
		qp["brutalDown"] = fmt.Sprintf("%d mbps", downMbps)
	}
	if s.HyMaxIdleTimeout >= 4 {
		qp["maxIdleTimeout"] = s.HyMaxIdleTimeout
	}
	if s.HyKeepAlivePeriod >= 2 {
		qp["keepAlivePeriod"] = s.HyKeepAlivePeriod
	}
	if s.HyDisablePMTU {
		qp["disablePathMTUDiscovery"] = true
	}
	if len(qp) > 0 {
		fm["quicParams"] = qp
	}
	return fm
}

// GenerateMainConfig builds the complete Xray JSON configuration for the active profile.
func GenerateMainConfig(p model.Profile, settings model.AppSettings, rules []model.RoutingRule, opts GenerateOptions) ([]byte, error) {
	cfgBytes, _, err := GenerateMainConfigWithWarnings(p, settings, rules, opts)
	return cfgBytes, err
}

// GenerateMainConfigWithWarnings builds the full Xray config and returns non-fatal configuration warnings.
func GenerateMainConfigWithWarnings(p model.Profile, settings model.AppSettings, rules []model.RoutingRule, opts GenerateOptions) ([]byte, []string, error) {
	if opts.APIPort <= 0 {
		opts.APIPort = 10085
	}
	if opts.AetherPort > 0 {
		settings.Core.AetherListenPort = opts.AetherPort
	} else if settings.Core.AetherListenPort <= 0 {
		settings.Core.AetherListenPort = 1819
	}
	if opts.PsiphonPort > 0 {
		settings.Core.PsiphonListenPort = opts.PsiphonPort
	} else if settings.Core.PsiphonListenPort <= 0 {
		settings.Core.PsiphonListenPort = 1821
	}
	if opts.HysteriaPort > 0 {
		settings.Core.HysteriaListenPort = opts.HysteriaPort
	} else if settings.Core.HysteriaListenPort <= 0 {
		settings.Core.HysteriaListenPort = 1829
	}
	if opts.DNSTunnelPort > 0 {
		settings.Core.DNSTunnelListenPort = opts.DNSTunnelPort
	} else if settings.Core.DNSTunnelListenPort <= 0 {
		settings.Core.DNSTunnelListenPort = 1839
	}
	if opts.FirefoxVPNPort > 0 {
		settings.Core.FirefoxVPNListenPort = opts.FirefoxVPNPort
	} else if settings.Core.FirefoxVPNListenPort <= 0 {
		settings.Core.FirefoxVPNListenPort = 1849
	}
	targetOS := strings.ToLower(strings.TrimSpace(opts.TargetOS))
	if targetOS == "" {
		targetOS = runtime.GOOS
	}

	var warnings []string
	if opts.Balancer == nil && p.IsCustom && strings.TrimSpace(p.Settings.CustomJSON) != "" {
		b, err := prepareCustomConfig(p.Settings.CustomJSON, opts.APIPort)
		return b, warnings, err
	}
	warnings = append(warnings, detectCompanionCoreConflicts(p, opts)...)

	listenAddr := "127.0.0.1"
	if settings.Inbounds.AllowLAN {
		listenAddr = "0.0.0.0"
	}

	destOverride := []string{"http", "tls", "quic"}
	if settings.DNS.FakeDNS {
		destOverride = []string{"fakedns", "http", "tls", "quic"}
	}
	sniffing := map[string]any{
		"enabled":      settings.Inbounds.SniffingEnabled,
		"destOverride": destOverride,
		"routeOnly":    settings.Inbounds.SniffingRouteOnly,
	}

	socksSettings := map[string]any{
		"udp": settings.Inbounds.SocksUDP,
	}
	if settings.Inbounds.SocksAuth && settings.Inbounds.SocksUsername != "" {
		socksSettings["auth"] = "password"
		socksSettings["accounts"] = []any{
			map[string]any{
				"user": settings.Inbounds.SocksUsername,
				"pass": settings.Inbounds.SocksPassword,
			},
		}
	} else {
		socksSettings["auth"] = "noauth"
	}
	if settings.Inbounds.SocksUDPAddress != "" {
		socksSettings["ip"] = settings.Inbounds.SocksUDPAddress
	}

	inbounds := []any{
		map[string]any{
			"tag":      "api-in",
			"listen":   "127.0.0.1",
			"port":     opts.APIPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": "127.0.0.1",
			},
		},
		map[string]any{
			"tag":      "socks-in",
			"listen":   listenAddr,
			"port":     settings.Inbounds.SocksPort,
			"protocol": "socks",
			"settings": socksSettings,
			"sniffing": sniffing,
		},
		map[string]any{
			"tag":      "http-in",
			"listen":   listenAddr,
			"port":     settings.Inbounds.HTTPPort,
			"protocol": "http",
			"settings": map[string]any{},
			"sniffing": sniffing,
		},
	}

	if settings.TUN.Enabled {
		inbounds = append(inbounds, buildTUNInbound(settings, opts, targetOS, sniffing))
		if opts.TUNBypassPort > 0 {
			inbounds = append(inbounds, map[string]any{
				"tag":      "tun-bypass-in",
				"listen":   "127.0.0.1",
				"port":     opts.TUNBypassPort,
				"protocol": "socks",
				"settings": map[string]any{
					"auth": "noauth",
					"udp":  true,
					"ip":   "127.0.0.1",
				},
			})
		}
	}

	// Extra user-configured inbounds (SOCKS5, HTTP, Dokodemo-door TProxy/Redirect) + optional port-to-node pinning.
	var pinnedRules []any
	var pinnedProfileIDs []int64
	seenPinned := map[int64]bool{}
	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.Port < 1 || ex.Port > 65535 {
			continue
		}
		tag := strings.TrimSpace(ex.Tag)
		if tag == "" {
			tag = fmt.Sprintf("extra-in-%d", ex.ID)
		}
		exListen := strings.TrimSpace(ex.Listen)
		if exListen == "" {
			exListen = listenAddr
		}
		ib := map[string]any{
			"tag":      tag,
			"listen":   exListen,
			"port":     ex.Port,
			"protocol": ex.Protocol,
		}
		if ex.Sniffing {
			ib["sniffing"] = sniffing
		}
		switch ex.Protocol {
		case "socks":
			ss := map[string]any{"udp": ex.UDP}
			if ex.Username != "" {
				ss["auth"] = "password"
				ss["accounts"] = []any{map[string]any{"user": ex.Username, "pass": ex.Password}}
			} else {
				ss["auth"] = "noauth"
			}
			ib["settings"] = ss
		case "http":
			hs := map[string]any{}
			if ex.Username != "" {
				hs["accounts"] = []any{map[string]any{"user": ex.Username, "pass": ex.Password}}
			}
			ib["settings"] = hs
		case "dokodemo-door":
			ib["settings"] = map[string]any{
				"network":        "tcp,udp",
				"followRedirect": true,
			}
			if ex.TProxy == "tproxy" || ex.TProxy == "redirect" {
				ib["streamSettings"] = map[string]any{
					"sockopt": map[string]any{
						"tproxy": ex.TProxy,
					},
				}
			}
		}
		inbounds = append(inbounds, ib)

		if ex.TargetProfileID != nil && *ex.TargetProfileID > 0 {
			if targetProf, ok := opts.AllProfiles[*ex.TargetProfileID]; ok && !targetProf.IsCustom {
				pinnedTag := fmt.Sprintf("pinned-%d", targetProf.ID)
				pinnedRules = append(pinnedRules, map[string]any{
					"type":        "field",
					"inboundTag":  []string{tag},
					"outboundTag": pinnedTag,
				})
				if !seenPinned[targetProf.ID] {
					seenPinned[targetProf.ID] = true
					pinnedProfileIDs = append(pinnedProfileIDs, targetProf.ID)
				}
			}
		}
	}

	var outbounds []any
	emittedOutboundTags := map[string]bool{}
	appendUniqueOutbounds := func(chain []map[string]any) {
		for _, ob := range chain {
			t, _ := ob["tag"].(string)
			if t != "" && emittedOutboundTags[t] {
				continue
			}
			if t != "" {
				emittedOutboundTags[t] = true
			}
			outbounds = append(outbounds, ob)
		}
	}

	var observatoryCfg map[string]any
	var balancersCfg []any
	useBalancer := opts.Balancer != nil && len(opts.BalancerMembers) > 0

	if useBalancer {
		memberTags := make(map[int64]string, len(opts.BalancerMembers))
		for _, m := range opts.BalancerMembers {
			if m.IsCustom {
				warnings = append(warnings, fmt.Sprintf("Balancer skipped custom JSON profile %q", m.Remark))
				continue
			}
			tag := fmt.Sprintf("proxy-%d", m.ID)
			chain, err := buildOutboundChainWithOS(m, settings, tag, opts.AllProfiles, targetOS)
			if err != nil {
				return nil, warnings, err
			}
			appendUniqueOutbounds(chain)
			memberTags[m.ID] = tag
			warnings = append(warnings, DialModeWarnings(m, settings, targetOS)...)
		}
		if len(outbounds) == 0 {
			return nil, warnings, fmt.Errorf("balancer %q has no valid non-custom members", opts.Balancer.Name)
		}

		strategy := opts.Balancer.Strategy
		if strategy == "" {
			strategy = "leastPing"
		}
		if strategy == "leastPing" || strategy == "leastLoad" {
			probeURL := settings.Test.RealDelayURL
			if probeURL == "" {
				probeURL = "https://www.gstatic.com/generate_204"
			}
			observatoryCfg = map[string]any{
				"subjectSelector":   []string{"proxy-"},
				"probeURL":          probeURL,
				"probeInterval":     "30s",
				"enableConcurrency": true,
			}
		}
		balEntry := map[string]any{
			"tag":      "balancer-main",
			"selector": []string{"proxy-"},
			"strategy": map[string]any{
				"type": strategy,
			},
		}
		if opts.Balancer.FallbackProfileID != nil {
			if fbTag, ok := memberTags[*opts.Balancer.FallbackProfileID]; ok {
				balEntry["fallbackTag"] = fbTag
			}
		}
		balancersCfg = []any{balEntry}
	} else {
		chain, err := buildOutboundChainWithOS(p, settings, "proxy", opts.AllProfiles, targetOS)
		if err != nil {
			return nil, warnings, err
		}
		if settings.Mux.Enabled && shouldSkipMux(p) {
			warnings = append(warnings, "Mux was skipped automatically because this protocol/transport (Vision, XHTTP, or Hysteria2) manages its own multiplexing")
		}
		appendUniqueOutbounds(chain)
		warnings = append(warnings, DialModeWarnings(p, settings, targetOS)...)
	}

	// Emit any pinned outbounds referenced by ExtraInbounds
	for _, pid := range pinnedProfileIDs {
		if targetProf, ok := opts.AllProfiles[pid]; ok {
			chain, err := buildOutboundChainWithOS(targetProf, settings, fmt.Sprintf("pinned-%d", pid), opts.AllProfiles, targetOS)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("Extra inbound pinned server %q error: %v", targetProf.Remark, err))
				continue
			}
			appendUniqueOutbounds(chain)
			warnings = append(warnings, DialModeWarnings(targetProf, settings, targetOS)...)
		}
	}

	// If an active/chained Aether profile itself chains over an upstream Xray server (dialer_proxy_id),
	// expose a loopback SOCKS5 bridge (aether-upstream-in -> aether-upstream-out) for Aether's --upstream flag.
	var aetherUpstreamRule map[string]any
	if aetherProf, upstreamProf := FindActiveAetherProfile(p, opts); aetherProf != nil && upstreamProf != nil && !model.IsPsiphonProtocol(upstreamProf.Protocol) && !model.IsFirefoxVPNProtocol(upstreamProf.Protocol) {
		upPort := opts.AetherUpstreamPort
		if upPort <= 0 {
			upPort = settings.Core.AetherListenPort + 3
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "aether-upstream-in",
			"listen":   "127.0.0.1",
			"port":     upPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
				"ip":   "127.0.0.1",
			},
		})
		upChain, err := buildOutboundChainWithOS(*upstreamProf, settings, "aether-upstream-out", opts.AllProfiles, targetOS)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Aether upstream relay %q error: %v", upstreamProf.Remark, err))
		} else {
			appendUniqueOutbounds(upChain)
			aetherUpstreamRule = map[string]any{
				"type":        "field",
				"inboundTag":  []string{"aether-upstream-in"},
				"outboundTag": "aether-upstream-out",
			}
		}
	}

	// If an active/chained Psiphon profile itself chains over an upstream Xray server (including WireGuard/WARP),
	// expose a loopback SOCKS5 bridge (psiphon-upstream-in -> psiphon-upstream-out) for Psiphon's UpstreamProxyURL.
	var psiphonUpstreamRule map[string]any
	if psiProf, psiUp := FindActivePsiphonProfile(p, opts); psiProf != nil && psiUp != nil &&
		!strings.EqualFold(psiUp.Protocol, "aether") && !model.IsNativeHysteriaProfile(*psiUp) && !model.IsDNSTunnelProfile(*psiUp) && !model.IsFirefoxVPNProtocol(psiUp.Protocol) {
		upPort := opts.PsiphonUpstreamPort
		if upPort <= 0 {
			upPort = settings.Core.PsiphonListenPort + 3
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "psiphon-upstream-in",
			"listen":   "127.0.0.1",
			"port":     upPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
				"ip":   "127.0.0.1",
			},
		})
		upChain, err := buildOutboundChainWithOS(*psiUp, settings, "psiphon-upstream-out", opts.AllProfiles, targetOS)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Psiphon upstream relay %q error: %v", psiUp.Remark, err))
		} else {
			appendUniqueOutbounds(upChain)
			psiphonUpstreamRule = map[string]any{
				"type":        "field",
				"inboundTag":  []string{"psiphon-upstream-in"},
				"outboundTag": "psiphon-upstream-out",
			}
		}
	}

	// If an active/chained Firefox VPN profile itself chains over an upstream Xray server (VLESS/VMess/Trojan/SS/WG),
	// expose a loopback SOCKS5 bridge (firefoxvpn-upstream-in -> firefoxvpn-upstream-out) for network.upstream_proxy.
	var firefoxVPNUpstreamRule map[string]any
	if ffProf, ffUp := FindActiveFirefoxVPNProfile(p, opts); ffProf != nil && ffUp != nil &&
		!strings.EqualFold(ffUp.Protocol, "aether") && !model.IsPsiphonProtocol(ffUp.Protocol) && !model.IsNativeHysteriaProfile(*ffUp) && !model.IsDNSTunnelProfile(*ffUp) {
		upPort := opts.FirefoxVPNUpstreamPort
		if upPort <= 0 {
			ffBase := settings.Core.FirefoxVPNListenPort
			if ffBase <= 0 {
				ffBase = 1849
			}
			upPort = ffBase + 3
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      "firefoxvpn-upstream-in",
			"listen":   "127.0.0.1",
			"port":     upPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
				"ip":   "127.0.0.1",
			},
		})
		upChain, err := buildOutboundChainWithOS(*ffUp, settings, "firefoxvpn-upstream-out", opts.AllProfiles, targetOS)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Firefox VPN upstream relay %q error: %v", ffUp.Remark, err))
		} else {
			appendUniqueOutbounds(upChain)
			firefoxVPNUpstreamRule = map[string]any{
				"type":        "field",
				"inboundTag":  []string{"firefoxvpn-upstream-in"},
				"outboundTag": "firefoxvpn-upstream-out",
			}
		}
	}

	if settings.Fragment.Enabled {
		fragSockopt := map[string]any{"tcpNoDelay": true}
		if settings.TUN.Enabled && settings.TUN.SOFMark > 0 && targetOS == "linux" {
			fragSockopt["mark"] = settings.TUN.SOFMark
		}
		outbounds = append(outbounds, map[string]any{
			"tag":      "fragment",
			"protocol": "freedom",
			"settings": map[string]any{
				"domainStrategy": "AsIs",
				"fragment": map[string]any{
					"packets":  settings.Fragment.Packets,
					"length":   settings.Fragment.Length,
					"interval": settings.Fragment.Interval,
				},
			},
			"streamSettings": map[string]any{
				"sockopt": fragSockopt,
			},
		})
	}
	directOut := map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}}
	if settings.TUN.Enabled && settings.TUN.SOFMark > 0 && targetOS == "linux" {
		directOut["streamSettings"] = map[string]any{
			"sockopt": map[string]any{"mark": settings.TUN.SOFMark},
		}
	} else if settings.TUN.Enabled && targetOS == "darwin" && strings.TrimSpace(opts.TUNPhysicalInterface) != "" {
		directOut["streamSettings"] = map[string]any{
			"sockopt": map[string]any{"interface": strings.TrimSpace(opts.TUNPhysicalInterface)},
		}
	}
	outbounds = append(outbounds,
		directOut,
		map[string]any{"tag": "block", "protocol": "blackhole", "settings": map[string]any{}},
	)
	if settings.TUN.Enabled && settings.TUN.DNSHijack {
		outbounds = append(outbounds, map[string]any{"tag": "dns-out", "protocol": "dns"})
	}

	routingRules := []any{
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api-in"},
			"outboundTag": "api",
		},
	}
	if settings.TUN.Enabled && opts.TUNBypassPort > 0 {
		routingRules = append(routingRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-bypass-in"},
			"outboundTag": "direct",
		})
	}
	if aetherUpstreamRule != nil {
		routingRules = append(routingRules, aetherUpstreamRule)
	}
	if psiphonUpstreamRule != nil {
		routingRules = append(routingRules, psiphonUpstreamRule)
	}
	if firefoxVPNUpstreamRule != nil {
		routingRules = append(routingRules, firefoxVPNUpstreamRule)
	}
	if len(pinnedRules) > 0 {
		routingRules = append(routingRules, pinnedRules...)
	}
	if settings.TUN.Enabled && settings.TUN.DNSHijack {
		routingRules = append(routingRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"tun-in"},
			"port":        "53",
			"outboundTag": "dns-out",
		})
	}

	geoReady := hasGeoFiles(opts.AssetsDir)
	if !geoReady && strings.EqualFold(settings.Routing.Mode, "rule") {
		warnings = append(warnings, "geoip.dat or geosite.dat missing; geo-based rules skipped until updated in Core tab")
	}

	switch strings.ToLower(settings.Routing.Mode) {
	case "direct":
		routingRules = append(routingRules, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": "direct",
		})
	case "global":
		if useBalancer {
			routingRules = append(routingRules, map[string]any{
				"type":        "field",
				"network":     "tcp,udp",
				"balancerTag": "balancer-main",
			})
		}
	default: // "rule"
		if len(rules) > 0 {
			for _, r := range rules {
				if !r.Enabled {
					continue
				}
				ruleMap := map[string]any{
					"type":        "field",
					"outboundTag": r.OutboundTag,
				}
				if len(r.Domains) > 0 {
					if !geoReady && containsGeoPrefix(r.Domains) {
						continue
					}
					ruleMap["domain"] = r.Domains
				}
				if len(r.IPs) > 0 {
					if !geoReady && containsGeoPrefix(r.IPs) {
						continue
					}
					ruleMap["ip"] = r.IPs
				}
				if r.Ports != "" {
					ruleMap["port"] = r.Ports
				}
				if r.Network != "" {
					ruleMap["network"] = r.Network
				}
				if len(r.Protocols) > 0 {
					ruleMap["protocol"] = r.Protocols
				}
				routingRules = append(routingRules, ruleMap)
			}
			// Always ensure private LAN IPs stay direct even if user didn't add a rule
			if !geoReady {
				routingRules = append(routingRules, map[string]any{
					"type":        "field",
					"ip":          []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"},
					"outboundTag": "direct",
				})
			}
		} else {
			if geoReady {
				routingRules = append(routingRules,
					map[string]any{
						"type":        "field",
						"ip":          []string{"geoip:private"},
						"outboundTag": "direct",
					},
					map[string]any{
						"type":        "field",
						"domain":      []string{"geosite:ir"},
						"outboundTag": "direct",
					},
					map[string]any{
						"type":        "field",
						"ip":          []string{"geoip:ir"},
						"outboundTag": "direct",
					},
				)
			} else {
				routingRules = append(routingRules, map[string]any{
					"type":        "field",
					"ip":          []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"},
					"outboundTag": "direct",
				})
			}
		}
		if useBalancer {
			routingRules = append(routingRules, map[string]any{
				"type":        "field",
				"network":     "tcp,udp",
				"balancerTag": "balancer-main",
			})
		}
	}

	routingObj := map[string]any{
		"domainStrategy": settings.Routing.DomainStrategy,
		"rules":          routingRules,
	}
	if len(balancersCfg) > 0 {
		routingObj["balancers"] = balancersCfg
	}

	logObj := map[string]any{
		"loglevel": settings.Core.LogLevel,
	}
	// Never write log files to disk; suppress noisy per-connection access logs unless RAM connection capture or debug/info is enabled.
	if !settings.Core.AccessLogStream {
		if lvl := strings.ToLower(strings.TrimSpace(settings.Core.LogLevel)); lvl != "debug" && lvl != "info" {
			logObj["access"] = "none"
		}
	}

	doc := map[string]any{
		"log": logObj,
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"dns":       buildDNSConfig(settings.DNS, geoReady),
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routingObj,
	}
	if settings.DNS.FakeDNS {
		pool := strings.TrimSpace(settings.DNS.FakeDNSPool)
		if pool == "" {
			pool = "198.18.0.0/15"
		}
		doc["fakedns"] = []any{
			map[string]any{
				"ipPool":   pool,
				"poolSize": 65535,
			},
		}
	}
	if observatoryCfg != nil {
		doc["observatory"] = observatoryCfg
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	return b, warnings, err
}

func detectCompanionCoreConflicts(p model.Profile, opts GenerateOptions) []string {
	type coreEntry struct {
		key   string
		label string
	}
	cores := []coreEntry{
		{key: "aether", label: "Aether"},
		{key: "psiphon", label: "Psiphon"},
		{key: "hysteria", label: "Hysteria 2"},
		{key: "dnstunnel", label: "DNS Tunnel"},
		{key: "firefoxvpn", label: "Firefox VPN"},
	}

	classify := func(prof model.Profile) string {
		if prof.IsCustom || prof.Protocol == "" {
			return ""
		}
		if strings.EqualFold(prof.Protocol, "aether") {
			return "aether"
		}
		if model.IsPsiphonProtocol(prof.Protocol) {
			return "psiphon"
		}
		if model.IsNativeHysteriaProfile(prof) {
			return "hysteria"
		}
		if model.IsDNSTunnelProfile(prof) {
			return "dnstunnel"
		}
		if model.IsFirefoxVPNProtocol(prof.Protocol) {
			return "firefoxvpn"
		}
		return ""
	}

	collected := make(map[string][]model.Profile, len(cores))
	seenIDs := make(map[string]map[int64]bool, len(cores))
	seenZero := make(map[string]map[string]bool, len(cores))
	for _, c := range cores {
		seenIDs[c.key] = map[int64]bool{}
		seenZero[c.key] = map[string]bool{}
	}

	record := func(prof model.Profile) {
		key := classify(prof)
		if key == "" {
			return
		}
		if prof.ID > 0 {
			if seenIDs[key][prof.ID] {
				return
			}
			seenIDs[key][prof.ID] = true
		} else {
			if seenZero[key][prof.Remark] {
				return
			}
			seenZero[key][prof.Remark] = true
		}
		collected[key] = append(collected[key], prof)
	}

	walkChain := func(root model.Profile) {
		if root.IsCustom || root.Protocol == "" {
			return
		}
		visited := map[int64]bool{}
		cur := root
		for depth := 0; depth < 6; depth++ {
			if cur.ID > 0 {
				if visited[cur.ID] {
					break
				}
				visited[cur.ID] = true
			}
			record(cur)
			if cur.Settings.DialerProxyID == nil || *cur.Settings.DialerProxyID <= 0 {
				break
			}
			next, ok := opts.AllProfiles[*cur.Settings.DialerProxyID]
			if !ok || next.IsCustom {
				break
			}
			cur = next
		}
	}

	if opts.Balancer != nil && len(opts.BalancerMembers) > 0 {
		for _, m := range opts.BalancerMembers {
			walkChain(m)
		}
	} else {
		walkChain(p)
	}
	for _, ex := range opts.ExtraInbounds {
		if !ex.Enabled || ex.TargetProfileID == nil || *ex.TargetProfileID <= 0 {
			continue
		}
		if target, ok := opts.AllProfiles[*ex.TargetProfileID]; ok {
			walkChain(target)
		}
	}

	var warnings []string
	for _, c := range cores {
		list := collected[c.key]
		if len(list) <= 1 {
			continue
		}
		names := make([]string, 0, len(list))
		for _, prof := range list {
			name := strings.TrimSpace(prof.Remark)
			if name == "" {
				name = fmt.Sprintf("#%d", prof.ID)
			}
			names = append(names, fmt.Sprintf("%q", name))
		}
		warnings = append(warnings, fmt.Sprintf(
			"Multiple distinct %s profiles (%s) are active/pinned simultaneously; only %q will run on the shared %s core",
			c.label, strings.Join(names, ", "), list[0].Remark, c.label,
		))
	}
	return warnings
}

// GenerateTestConfig builds a temporary Xray config mapping each local SOCKS port 1:1 to its profile outbound.
func GenerateTestConfig(profiles []model.Profile, settings model.AppSettings, ports []int, allProfiles ...map[int64]model.Profile) ([]byte, error) {
	return GenerateTestConfigWithBypass(profiles, settings, ports, tun.BypassInfo{}, allProfiles...)
}

// GenerateTestConfigWithBypass builds a temporary Xray test config that routes all test traffic
// and DNS resolution around an active TUN interface (SO_MARK on Linux, physical interface + tun-bypass on Windows/macOS).
func GenerateTestConfigWithBypass(
	profiles []model.Profile,
	settings model.AppSettings,
	ports []int,
	bypass tun.BypassInfo,
	allProfiles ...map[int64]model.Profile,
) ([]byte, error) {
	return generateTestConfigWithOS(profiles, settings, ports, bypass, runtime.GOOS, allProfiles...)
}

func generateTestConfigWithOS(
	profiles []model.Profile,
	settings model.AppSettings,
	ports []int,
	bypass tun.BypassInfo,
	targetOS string,
	allProfiles ...map[int64]model.Profile,
) ([]byte, error) {
	if len(profiles) == 0 || len(profiles) != len(ports) {
		return nil, fmt.Errorf("profiles (%d) and ports (%d) must be non-empty and equal length", len(profiles), len(ports))
	}

	var profMap map[int64]model.Profile
	if len(allProfiles) > 0 {
		profMap = allProfiles[0]
	}

	inbounds := make([]any, 0, len(profiles))
	outbounds := make([]any, 0, len(profiles)+2)
	emittedTags := map[string]bool{}
	rules := make([]any, 0, len(profiles)+1)

	// Disable fragment during isolated test config generation unless explicitly handled
	testSettings := settings
	testSettings.Fragment.Enabled = false
	testSettings.TUN.Enabled = false

	targetOS = strings.ToLower(strings.TrimSpace(targetOS))
	if targetOS == "" {
		targetOS = runtime.GOOS
	}

	var obBypass outboundBypass
	useSOCKSBypass := false
	if bypass.Active {
		if targetOS == "linux" {
			mark := bypass.SOMark
			if mark <= 0 {
				mark = settings.TUN.SOFMark
			}
			if mark <= 0 {
				mark = 255
			}
			testSettings.TUN.Enabled = true
			testSettings.TUN.SOFMark = mark
			obBypass.soMark = mark
		} else {
			if bypass.PhysicalInterface != "" {
				obBypass.iface = bypass.PhysicalInterface
			} else if bypass.SOCKSPort > 0 {
				obBypass.dialerProxy = "tun-bypass"
			}
			if bypass.SOCKSPort > 0 {
				useSOCKSBypass = true
			}
		}
	}

	for i, p := range profiles {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)

		chain, err := buildOutboundChainWithBypass(p, testSettings, outTag, profMap, targetOS, obBypass)
		if err != nil {
			return nil, err
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     ports[i],
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
				"ip":   "127.0.0.1",
			},
		})
		for _, ob := range chain {
			t, _ := ob["tag"].(string)
			if t != "" && emittedTags[t] {
				continue
			}
			if t != "" {
				emittedTags[t] = true
			}
			outbounds = append(outbounds, ob)
		}
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})
	}

	if useSOCKSBypass {
		outbounds = append(outbounds, map[string]any{
			"tag":      "tun-bypass",
			"protocol": "socks",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address": "127.0.0.1",
						"port":    bypass.SOCKSPort,
					},
				},
			},
		})
	}

	directOut := map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}}
	if obBypass.soMark > 0 && targetOS == "linux" {
		directOut["streamSettings"] = map[string]any{
			"sockopt": map[string]any{"mark": obBypass.soMark},
		}
	} else if obBypass.iface != "" && targetOS != "linux" {
		directOut["streamSettings"] = map[string]any{
			"sockopt": map[string]any{"interface": obBypass.iface},
		}
	}
	outbounds = append(outbounds, directOut)

	doc := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}

	if bypass.Active {
		dnsOutTag := "direct"
		if useSOCKSBypass {
			dnsOutTag = "tun-bypass"
		}
		rules = append([]any{map[string]any{
			"type":        "field",
			"inboundTag":  []string{"test-dns"},
			"outboundTag": dnsOutTag,
		}}, rules...)
		doc["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"rules":          rules,
		}
		doc["dns"] = map[string]any{
			"tag":           "test-dns",
			"queryStrategy": "UseIP",
			"servers":       collectTestDNSServers(settings.DNS.DirectServers, targetOS, useSOCKSBypass),
		}
	}

	return json.Marshal(doc)
}

func collectTestDNSServers(directServers []string, targetOS string, useSOCKSBypass bool) []any {
	var servers []any
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		servers = append(servers, s)
	}
	for _, entry := range directServers {
		s := strings.TrimSpace(entry)
		if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			add(ip.String())
		}
	}
	if targetOS != "linux" && !useSOCKSBypass {
		add("https://1.1.1.1/dns-query")
		add("https://8.8.8.8/dns-query")
	}
	add("8.8.8.8")
	add("1.1.1.1")
	return servers
}

func buildDNSConfig(dnsCfg model.DNSSettings, geoReady bool) map[string]any {
	var servers []any
	if dnsCfg.FakeDNS {
		servers = append(servers, "fakedns")
	}
	for _, s := range dnsCfg.RemoteServers {
		if strings.TrimSpace(s) != "" {
			servers = append(servers, strings.TrimSpace(s))
		}
	}
	if len(servers) == 0 {
		servers = append(servers, "https://1.1.1.1/dns-query")
	}
	if geoReady && len(dnsCfg.DirectServers) > 0 && strings.TrimSpace(dnsCfg.DirectServers[0]) != "" {
		servers = append(servers, map[string]any{
			"address": strings.TrimSpace(dnsCfg.DirectServers[0]),
			"domains": []string{"geosite:ir"},
		})
	}
	servers = append(servers, "localhost")

	qs := dnsCfg.QueryStrategy
	if qs == "" {
		qs = "UseIP"
	}
	dnsObj := map[string]any{
		"queryStrategy": qs,
		"servers":       servers,
	}
	if len(dnsCfg.Hosts) > 0 {
		hosts := make(map[string]string, len(dnsCfg.Hosts))
		for k, v := range dnsCfg.Hosts {
			tk := strings.TrimSpace(k)
			tv := strings.TrimSpace(v)
			if tk != "" && tv != "" {
				hosts[tk] = tv
			}
		}
		if len(hosts) > 0 {
			dnsObj["hosts"] = hosts
		}
	}
	return dnsObj
}

func prepareCustomConfig(raw string, apiPort int) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("invalid custom xray JSON: %w", err)
	}
	if _, ok := doc["api"]; !ok {
		doc["api"] = map[string]any{
			"tag":      "api",
			"services": []string{"StatsService"},
		}
		doc["stats"] = map[string]any{}
		if inbounds, ok := doc["inbounds"].([]any); ok {
			inbounds = append(inbounds, map[string]any{
				"tag":      "api-in",
				"listen":   "127.0.0.1",
				"port":     apiPort,
				"protocol": "dokodemo-door",
				"settings": map[string]any{"address": "127.0.0.1"},
			})
			doc["inbounds"] = inbounds
		}
	}
	return json.MarshalIndent(doc, "", "  ")
}

func hasGeoFiles(assetsDir string) bool {
	if assetsDir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(assetsDir, "geoip.dat")); err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(assetsDir, "geosite.dat")); err != nil {
		return false
	}
	return true
}

func containsGeoPrefix(entries []string) bool {
	for _, e := range entries {
		if strings.HasPrefix(e, "geoip:") || strings.HasPrefix(e, "geosite:") {
			return true
		}
	}
	return false
}

const windowsWintunGUID = "c2a1b4e0-7d3f-4e1a-9b2c-8f6e5d4c3b2a"

func buildTUNInbound(settings model.AppSettings, opts GenerateOptions, targetOS string, sniffing map[string]any) map[string]any {
	rawName := strings.TrimSpace(opts.TUNInterfaceOverride)
	if rawName == "" {
		rawName = settings.TUN.InterfaceName
	}
	tunName := tun.NormalizeInterfaceName(targetOS, rawName)

	mtu := settings.TUN.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	gatewayIPv4 := strings.TrimSpace(settings.TUN.Address)
	if gatewayIPv4 == "" {
		gatewayIPv4 = "172.19.0.1/30"
	}

	switch targetOS {
	case "windows":
		gateways := []string{gatewayIPv4}
		routes := []string{"0.0.0.0/0"}
		if settings.TUN.EnableIPv6 {
			gateways = append(gateways, "fc00::1/64")
			routes = append(routes, "::/0")
		}
		tunSet := map[string]any{
			"name":                   tunName,
			"desc":                   "c2ray Wintun",
			"guid":                   windowsWintunGUID,
			"mtu":                    mtu,
			"gateway":                gateways,
			"dns":                    extractTUNInterfaceDNS(settings.DNS.RemoteServers),
			"userLevel":              0,
			"autoOutboundsInterface": "auto",
		}
		if settings.TUN.AutoRoute {
			tunSet["autoSystemRoutingTable"] = routes
			if settings.TUN.WFPBlockLeak {
				tunSet["autoSystemWfpBlockLeak"] = []string{"dns", "misconfigtun"}
			}
		}
		return map[string]any{
			"tag":      "tun-in",
			"protocol": "tun",
			"settings": tunSet,
			"sniffing": sniffing,
		}
	case "darwin":
		gateways := []string{gatewayIPv4}
		routes := []string{"0.0.0.0/0"}
		if settings.TUN.EnableIPv6 {
			gateways = append(gateways, "fc00::1/64")
			routes = append(routes, "::/0")
		}
		tunSet := map[string]any{
			"name":                   tunName,
			"mtu":                    mtu,
			"gateway":                gateways,
			"userLevel":              0,
			"autoOutboundsInterface": "auto",
		}
		if settings.TUN.AutoRoute {
			tunSet["autoSystemRoutingTable"] = routes
		}
		return map[string]any{
			"tag":      "tun-in",
			"protocol": "tun",
			"settings": tunSet,
			"sniffing": sniffing,
		}
	default:
		return map[string]any{
			"tag":      "tun-in",
			"protocol": "tun",
			"settings": map[string]any{
				"name":      tunName,
				"MTU":       mtu,
				"userLevel": 0,
			},
			"sniffing": sniffing,
		}
	}
}

func extractTUNInterfaceDNS(remote []string) []string {
	var ips []string
	seen := map[string]bool{}
	for _, entry := range remote {
		s := strings.TrimSpace(entry)
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			canon := ip.String()
			if !seen[canon] {
				seen[canon] = true
				ips = append(ips, canon)
			}
		}
	}
	if len(ips) == 0 {
		return []string{"1.1.1.1", "8.8.8.8"}
	}
	return ips
}
