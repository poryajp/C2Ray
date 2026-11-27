package share

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"c2ray/internal/model"
)

// Serialize converts a Profile back into a standard share URI (or raw JSON for custom profiles).
func Serialize(p model.Profile) (string, error) {
	if p.IsCustom {
		return p.Settings.CustomJSON, nil
	}

	hostPort := net.JoinHostPort(p.Address, strconv.Itoa(p.Port))
	frag := ""
	if p.Remark != "" {
		frag = "#" + url.QueryEscape(p.Remark)
	}

	switch strings.ToLower(p.Protocol) {
	case "vless":
		q := url.Values{}
		q.Set("type", firstNonEmpty(p.Settings.Network, p.Network, "tcp"))
		q.Set("encryption", firstNonEmpty(p.Settings.Encryption, "none"))
		sec := firstNonEmpty(p.Settings.TLS, p.Security, "none")
		q.Set("security", sec)
		addCommonQuery(q, p.Settings)
		if p.Settings.Flow != "" {
			q.Set("flow", p.Settings.Flow)
			if p.Settings.TestPre > 0 {
				q.Set("testpre", strconv.Itoa(p.Settings.TestPre))
			}
			if len(p.Settings.TestSeed) >= 4 {
				parts := make([]string, 4)
				for i := 0; i < 4; i++ {
					parts[i] = strconv.Itoa(p.Settings.TestSeed[i])
				}
				q.Set("testseed", strings.Join(parts, ","))
			}
		}
		return fmt.Sprintf("vless://%s@%s?%s%s", p.Settings.UUID, hostPort, q.Encode(), frag), nil

	case "vmess":
		netName := normalizeNetwork(firstNonEmpty(p.Settings.Network, p.Network, "tcp"))
		tlsVal := strings.ToLower(firstNonEmpty(p.Settings.TLS, p.Security, "none"))
		if tlsVal == "none" {
			tlsVal = ""
		}
		doc := map[string]any{
			"v":    "2",
			"ps":   p.Remark,
			"add":  p.Address,
			"port": strconv.Itoa(p.Port),
			"id":   p.Settings.UUID,
			"aid":  strconv.Itoa(p.Settings.AlterID),
			"scy":  firstNonEmpty(p.Settings.Security, "auto"),
			"net":  netName,
			"type": firstNonEmpty(p.Settings.HeaderType, p.Settings.Mode, "none"),
			"host": p.Settings.Host,
			"path": firstNonEmpty(p.Settings.Path, p.Settings.ServiceName, p.Settings.Seed),
			"tls":  tlsVal,
			"sni":  p.Settings.SNI,
			"alpn": strings.Join(p.Settings.ALPN, ","),
			"fp":   p.Settings.Fingerprint,
		}
		if p.Settings.AllowInsecure {
			doc["allowInsecure"] = true
		}
		if p.Settings.ECHConfigList != "" {
			doc["ech"] = p.Settings.ECHConfigList
		}
		if p.Settings.ECHForceQuery != "" {
			doc["echForceQuery"] = p.Settings.ECHForceQuery
		}
		if p.Settings.VerifyPeerCertByName != "" {
			doc["vcn"] = p.Settings.VerifyPeerCertByName
		}
		if p.Settings.PinnedPeerCertSha256 != "" {
			doc["pcs"] = p.Settings.PinnedPeerCertSha256
		}
		if p.Settings.PublicKey != "" {
			doc["pbk"] = p.Settings.PublicKey
		}
		if p.Settings.ShortID != "" {
			doc["sid"] = p.Settings.ShortID
		}
		if p.Settings.SpiderX != "" {
			doc["spx"] = p.Settings.SpiderX
		}
		if p.Settings.MLDSA65Verify != "" {
			doc["pqv"] = p.Settings.MLDSA65Verify
		}
		if p.Settings.Mode != "" {
			doc["mode"] = p.Settings.Mode
		}
		if p.Settings.Authority != "" {
			doc["authority"] = p.Settings.Authority
		}
		if p.Settings.ExtraJSON != "" {
			doc["extra"] = p.Settings.ExtraJSON
		}
		if p.Settings.FinalMaskJSON != "" {
			doc["fm"] = p.Settings.FinalMaskJSON
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(raw), nil

	case "trojan":
		q := url.Values{}
		q.Set("type", normalizeNetwork(firstNonEmpty(p.Settings.Network, p.Network, "tcp")))
		q.Set("security", firstNonEmpty(p.Settings.TLS, p.Security, "tls"))
		addCommonQuery(q, p.Settings)
		return fmt.Sprintf("trojan://%s@%s?%s%s", url.QueryEscape(p.Settings.Password), hostPort, q.Encode(), frag), nil

	case "shadowsocks", "ss":
		cred := p.Settings.Method + ":" + p.Settings.Password
		q := url.Values{}
		if p.Settings.UOT {
			q.Set("uot", "1")
			if p.Settings.UoTVersion == 1 || p.Settings.UoTVersion == 2 {
				q.Set("uotVersion", strconv.Itoa(p.Settings.UoTVersion))
			}
		}
		if p.Settings.FinalMaskJSON != "" {
			q.Set("fm", p.Settings.FinalMaskJSON)
		}
		qSuffix := ""
		if len(q) > 0 {
			qSuffix = "?" + q.Encode()
		}
		if strings.HasPrefix(p.Settings.Method, "2022-") {
			return fmt.Sprintf("ss://%s@%s%s%s", cred, hostPort, qSuffix, frag), nil
		}
		b64 := base64.RawURLEncoding.EncodeToString([]byte(cred))
		return fmt.Sprintf("ss://%s@%s%s%s", b64, hostPort, qSuffix, frag), nil

	case "socks":
		if p.Settings.Username != "" {
			return fmt.Sprintf("socks://%s:%s@%s%s", url.QueryEscape(p.Settings.Username), url.QueryEscape(p.Settings.Password), hostPort, frag), nil
		}
		return fmt.Sprintf("socks://%s%s", hostPort, frag), nil

	case "http":
		scheme := "http"
		if strings.EqualFold(p.Security, "tls") || strings.EqualFold(p.Settings.TLS, "tls") {
			scheme = "https"
		}
		if p.Settings.Username != "" {
			return fmt.Sprintf("%s://%s:%s@%s%s", scheme, url.QueryEscape(p.Settings.Username), url.QueryEscape(p.Settings.Password), hostPort, frag), nil
		}
		return fmt.Sprintf("%s://%s%s", scheme, hostPort, frag), nil

	case "wireguard", "wg":
		q := url.Values{}
		if p.Settings.WGPublicKey != "" {
			q.Set("publickey", p.Settings.WGPublicKey)
		}
		if p.Settings.WGPresharedKey != "" {
			q.Set("psk", p.Settings.WGPresharedKey)
		}
		if len(p.Settings.WGAddress) > 0 {
			q.Set("address", strings.Join(p.Settings.WGAddress, ","))
		}
		if len(p.Settings.WGAllowedIPs) > 0 {
			q.Set("allowedips", strings.Join(p.Settings.WGAllowedIPs, ","))
		}
		if p.Settings.WGKeepAlive > 0 {
			q.Set("keepalive", strconv.Itoa(p.Settings.WGKeepAlive))
		}
		if p.Settings.WGMTU > 0 {
			q.Set("mtu", strconv.Itoa(p.Settings.WGMTU))
		}
		if len(p.Settings.WGReserved) > 0 {
			parts := make([]string, len(p.Settings.WGReserved))
			for i, n := range p.Settings.WGReserved {
				parts[i] = strconv.Itoa(n)
			}
			q.Set("reserved", strings.Join(parts, ","))
		}
		if p.Settings.WGNoKernelTun {
			q.Set("nokerneltun", "1")
		}
		if len(p.Settings.WGRemoteDNS) > 0 {
			q.Set("remotedns", strings.Join(p.Settings.WGRemoteDNS, ","))
		}
		return fmt.Sprintf("wireguard://%s@%s?%s%s", url.QueryEscape(p.Settings.WGSecretKey), hostPort, q.Encode(), frag), nil

	case "hysteria2", "hy2":
		q := url.Values{}
		if p.Settings.SNI != "" {
			q.Set("sni", p.Settings.SNI)
		}
		if p.Settings.AllowInsecure {
			q.Set("insecure", "1")
		}
		if len(p.Settings.ALPN) > 0 {
			q.Set("alpn", strings.Join(p.Settings.ALPN, ","))
		}
		if p.Settings.Obfs != "" {
			q.Set("obfs", p.Settings.Obfs)
		}
		if p.Settings.ObfsPassword != "" {
			q.Set("obfs-password", p.Settings.ObfsPassword)
		}
		if p.Settings.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(p.Settings.UpMbps))
		}
		if p.Settings.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(p.Settings.DownMbps))
		}
		if p.Settings.HyCongestion != "" {
			q.Set("congestion", p.Settings.HyCongestion)
		}
		if p.Settings.HyUDPIdleTimeout > 0 {
			q.Set("udpIdleTimeout", strconv.Itoa(p.Settings.HyUDPIdleTimeout))
		}
		if p.Settings.HyMaxIdleTimeout > 0 {
			q.Set("maxIdleTimeout", strconv.Itoa(p.Settings.HyMaxIdleTimeout))
		}
		if p.Settings.HyKeepAlivePeriod > 0 {
			q.Set("keepAlivePeriod", strconv.Itoa(p.Settings.HyKeepAlivePeriod))
		}
		if p.Settings.HyDisablePMTU {
			q.Set("disablePathMTUDiscovery", "1")
		}
		if p.Settings.HyUDPHopPorts != "" {
			q.Set("mport", p.Settings.HyUDPHopPorts)
		}
		if p.Settings.HyUDPHopInterval != "" {
			q.Set("udphopInterval", p.Settings.HyUDPHopInterval)
		}
		if p.Settings.PinnedPeerCertSha256 != "" {
			q.Set("pcs", p.Settings.PinnedPeerCertSha256)
		}
		if p.Settings.VerifyPeerCertByName != "" {
			q.Set("vcn", p.Settings.VerifyPeerCertByName)
		}
		if p.Settings.ECHConfigList != "" {
			q.Set("ech", p.Settings.ECHConfigList)
		}
		if p.Settings.FinalMaskJSON != "" {
			q.Set("fm", p.Settings.FinalMaskJSON)
		}
		return fmt.Sprintf("hysteria2://%s@%s?%s%s", url.QueryEscape(p.Settings.Password), hostPort, q.Encode(), frag), nil

	case "aether":
		ac := p.Settings.Aether
		if ac == nil {
			ac = &model.AetherProfileConfig{Protocol: "masque", Transport: "h3", ScanMode: "balanced", IPVersion: "v4"}
		}
		proto := firstNonEmpty(strings.ToLower(ac.Protocol), "masque")
		transport := firstNonEmpty(strings.ToLower(ac.Transport), "h3")
		scanMode := firstNonEmpty(strings.ToLower(ac.ScanMode), "balanced")
		ipVer := firstNonEmpty(strings.ToLower(ac.IPVersion), "v4")
		overMasque := proto == "masque" || proto == "mim" || proto == "wg-over-masque"
		twoHops := proto == "gool" || proto == "mim" || proto == "wg-over-masque"

		q := url.Values{}
		q.Set("protocol", proto)
		q.Set("scan", scanMode)
		q.Set("ip", ipVer)
		if ac.Noize != "" && ac.Noize != "auto" && !(overMasque && transport == "h2") {
			q.Set("noize", ac.Noize)
		}
		if ac.DNS != "" {
			q.Set("dns", ac.DNS)
		}
		if ac.ExitLoc != "" {
			q.Set("exit_loc", strings.ToUpper(ac.ExitLoc))
		}
		if ac.ExitLocSecs > 0 {
			q.Set("exit_loc_secs", strconv.Itoa(ac.ExitLocSecs))
		}
		if overMasque {
			q.Set("transport", transport)
			if ac.NoQuicV2 {
				q.Set("no_quic_v2", "1")
			}
			if ac.H2Peer != "" {
				q.Set("h2_peer", ac.H2Peer)
			}
			if ac.MasqueSNI != "" && ac.MasqueSNI != "www.cloudflare.com" {
				q.Set("sni", ac.MasqueSNI)
			}
			if ac.TLSVerify {
				q.Set("tls_verify", "1")
			}
			if ac.Fragment {
				q.Set("fragment", "1")
				if ac.FragmentSize != "" {
					q.Set("fragment_size", ac.FragmentSize)
				}
				if ac.FragmentDelay != "" {
					q.Set("fragment_delay", ac.FragmentDelay)
				}
			}
			if ac.ECH {
				q.Set("ech", "1")
				if ac.ECHConfig != "" {
					q.Set("ech_config", ac.ECHConfig)
				}
				if ac.ECHDNS != "" {
					q.Set("ech_dns", ac.ECHDNS)
				}
				if ac.ECHDomain != "" {
					q.Set("ech_domain", ac.ECHDomain)
				}
			}
			if ac.Fingerprint != "" && ac.Fingerprint != "chrome" {
				q.Set("fingerprint", ac.Fingerprint)
			}
		}
		if twoHops {
			if ac.OuterEndpoint != "" {
				q.Set("outer", ac.OuterEndpoint)
			}
			if ac.InnerEndpoint != "" {
				q.Set("inner", ac.InnerEndpoint)
			}
		}
		if ac.Keepalive > 0 {
			q.Set("keepalive", strconv.Itoa(ac.Keepalive))
		}
		if ac.NoProfileRetry {
			q.Set("no_profile_retry", "1")
		}
		if ac.NoDataCheck {
			q.Set("no_data_check", "1")
		}
		if ac.ValidateSecs > 0 {
			q.Set("validate_secs", strconv.Itoa(ac.ValidateSecs))
		}
		if ac.StartupSecs > 0 {
			q.Set("startup_secs", strconv.Itoa(ac.StartupSecs))
		}
		if ac.ReconnectSecs > 0 {
			q.Set("reconnect_secs", strconv.Itoa(ac.ReconnectSecs))
		}
		if ac.Perf != "" {
			q.Set("perf", ac.Perf)
		}
		if ac.Team != "" {
			q.Set("team", ac.Team)
			if ac.Gateway {
				q.Set("gateway", "1")
			}
		}
		if ac.APIAddress != "" {
			q.Set("api_address", ac.APIAddress)
		}
		if ac.APISNI != "" {
			q.Set("api_sni", ac.APISNI)
		}
		if ac.APIHost != "" {
			q.Set("api_host", ac.APIHost)
		}
		if ac.QuickReconnect != nil && !*ac.QuickReconnect {
			q.Set("quick_reconnect", "0")
		}
		if p.Settings.FinalMaskJSON != "" {
			q.Set("fm", p.Settings.FinalMaskJSON)
		}
		endpoint := ""
		if !twoHops && strings.TrimSpace(p.Address) != "" && p.Port > 0 {
			endpoint = net.JoinHostPort(strings.TrimSpace(p.Address), strconv.Itoa(p.Port))
		}
		return fmt.Sprintf("aether://%s?%s%s", endpoint, q.Encode(), frag), nil

	default:
		return "", fmt.Errorf("cannot serialize protocol %q", p.Protocol)
	}
}

func addCommonQuery(q url.Values, s model.ProfileSettings) {
	if s.SNI != "" {
		q.Set("sni", s.SNI)
	}
	if s.Fingerprint != "" {
		q.Set("fp", s.Fingerprint)
	}
	if s.PublicKey != "" {
		q.Set("pbk", s.PublicKey)
	}
	if s.ShortID != "" {
		q.Set("sid", s.ShortID)
	}
	if s.SpiderX != "" {
		q.Set("spx", s.SpiderX)
	}
	if s.MLDSA65Verify != "" {
		q.Set("pqv", s.MLDSA65Verify)
	}
	if len(s.ALPN) > 0 {
		q.Set("alpn", strings.Join(s.ALPN, ","))
	}
	if s.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	if s.ECHConfigList != "" {
		q.Set("ech", s.ECHConfigList)
	}
	if s.ECHForceQuery != "" {
		q.Set("echForceQuery", s.ECHForceQuery)
	}
	if s.VerifyPeerCertByName != "" {
		q.Set("vcn", s.VerifyPeerCertByName)
	}
	if s.PinnedPeerCertSha256 != "" {
		q.Set("pcs", s.PinnedPeerCertSha256)
	}
	if s.Host != "" {
		q.Set("host", s.Host)
	}
	if s.Path != "" {
		q.Set("path", s.Path)
	}
	if s.ServiceName != "" {
		q.Set("serviceName", s.ServiceName)
	}
	if s.Authority != "" {
		q.Set("authority", s.Authority)
	}
	if s.Mode != "" {
		q.Set("mode", s.Mode)
	}
	if s.HeaderType != "" {
		q.Set("headerType", s.HeaderType)
	}
	if s.Seed != "" {
		q.Set("seed", s.Seed)
	}
	if s.XHTTPPaddingBytes != "" {
		q.Set("x_padding_bytes", s.XHTTPPaddingBytes)
	}
	if s.ExtraJSON != "" {
		q.Set("extra", s.ExtraJSON)
	}
	if s.FinalMaskJSON != "" {
		q.Set("fm", s.FinalMaskJSON)
	}
}
