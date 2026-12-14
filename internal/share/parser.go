package share

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"c2ray/internal/dnstunnel"
	"c2ray/internal/model"
)

// Parse accepts single/multi-line share links, base64 subscription payloads, or custom Xray JSON.
func Parse(input string) (profiles []model.Profile, parseErrors []string) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, nil
	}

	// 1. Check if input is JSON (single custom Xray config or array of objects/links).
	if strings.HasPrefix(trimmed, "{") {
		if p, ok := parseCustomJSON(trimmed); ok {
			return []model.Profile{p}, nil
		}
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []json.RawMessage
		if json.Unmarshal([]byte(trimmed), &arr) == nil {
			for idx, item := range arr {
				var strItem string
				if json.Unmarshal(item, &strItem) == nil {
					subProfiles, subErrs := Parse(strItem)
					profiles = append(profiles, subProfiles...)
					parseErrors = append(parseErrors, subErrs...)
					continue
				}
				if p, ok := parseCustomJSON(string(item)); ok {
					if p.Remark == "" {
						p.Remark = fmt.Sprintf("Custom Config #%d", idx+1)
					}
					profiles = append(profiles, p)
				}
			}
			return profiles, parseErrors
		}
	}

	// 1b. Check if input is a DNS tunnel client_config.toml snippet.
	if strings.Contains(trimmed, "DOMAINS") && (strings.Contains(trimmed, "ENCRYPTION_KEY") || strings.Contains(trimmed, "TUNNEL_MODE")) && !strings.Contains(trimmed, "://") {
		if p, err := dnstunnel.ParseTOMLProfile(trimmed); err == nil {
			return []model.Profile{p}, nil
		}
	}
	text := trimmed
	if !strings.Contains(text, "://") {
		if decoded, err := decodeBase64Flexible(text); err == nil && strings.Contains(decoded, "://") {
			text = decoded
		}
	}

	// 3. Parse line-by-line.
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := ParseLine(line)
		if err != nil {
			parseErrors = append(parseErrors, fmt.Sprintf("%s: %v", truncate(line, 48), err))
			continue
		}
		profiles = append(profiles, p)
	}
	return profiles, parseErrors
}

// ParseLine parses a single URI share link into a normalized Profile.
func ParseLine(line string) (model.Profile, error) {
	line = strings.TrimSpace(line)
	lower := strings.ToLower(line)

	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(line)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(line)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(line)
	case strings.HasPrefix(lower, "socks://") || strings.HasPrefix(lower, "socks5://"):
		return parseSocksOrHTTP(line, "socks")
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return parseSocksOrHTTP(line, "http")
	case strings.HasPrefix(lower, "wireguard://") || strings.HasPrefix(lower, "wg://"):
		return parseWireGuard(line)
	case strings.HasPrefix(lower, "hysteria2://") || strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2(line)
	case strings.HasPrefix(lower, "realm://") || strings.HasPrefix(lower, "realm+http://"):
		return parseRealm(line)
	case strings.HasPrefix(lower, "aether://"):
		return parseAether(line)
	case strings.HasPrefix(lower, "psiphon://"):
		return parsePsiphon(line)
	case strings.HasPrefix(lower, "firefoxvpn://") || strings.HasPrefix(lower, "ffvpn://") || strings.HasPrefix(lower, "armanvpn://"):
		return parseFirefoxVPN(line)
	case strings.HasPrefix(lower, "masterdns://"):
		return parseDNSTunnelLink(line, dnstunnel.EngineMasterDNS)
	case strings.HasPrefix(lower, "stormdns://"):
		return parseDNSTunnelLink(line, dnstunnel.EngineStormDNS)
	case strings.HasPrefix(lower, "cottendns://"):
		return parseDNSTunnelLink(line, dnstunnel.EngineCottenDNS)
	case strings.HasPrefix(lower, "soar://"):
		return parseDNSTunnelLink(line, dnstunnel.EngineSoar)
	default:
		return model.Profile{}, fmt.Errorf("unsupported URI scheme")
	}
}

// Fingerprint computes a stable identity hash used for deduplication and test preservation.
func Fingerprint(p model.Profile) string {
	if p.IsCustom {
		sum := sha256.Sum256([]byte(p.Remark + "|" + p.Settings.CustomJSON))
		return hex.EncodeToString(sum[:16])
	}
	aetherSig := ""
	if p.Settings.Aether != nil {
		if b, err := json.Marshal(p.Settings.Aether); err == nil {
			aetherSig = string(b)
		}
	}
	hySig := ""
	if p.Settings.Hysteria != nil {
		if b, err := json.Marshal(p.Settings.Hysteria); err == nil {
			hySig = string(b)
		}
	}
	dnsSig := ""
	if p.Settings.DNSTunnel != nil {
		if b, err := json.Marshal(p.Settings.DNSTunnel); err == nil {
			dnsSig = string(b)
		}
	}
	psiSig := ""
	if p.Settings.Psiphon != nil {
		if b, err := json.Marshal(p.Settings.Psiphon); err == nil {
			psiSig = string(b)
		}
	}
	ffSig := ""
	fpProto := strings.ToLower(p.Protocol)
	fpAddr := strings.ToLower(p.Address)
	fpSec := strings.ToLower(p.Security)
	if p.Settings.FirefoxVPN != nil {
		norm := *p.Settings.FirefoxVPN
		norm.AccountID = ""
		norm.SwitchThresholdPercent = 0
		norm.Country = strings.ToUpper(strings.TrimSpace(norm.Country))
		if norm.SharedRelayEnabled != nil && *norm.SharedRelayEnabled {
			norm.SharedRelayEnabled = nil
		}
		if norm.WarpEnabled != nil && *norm.WarpEnabled {
			norm.WarpEnabled = nil
		}
		if norm.DNSFallbackToSystem != nil && *norm.DNSFallbackToSystem {
			norm.DNSFallbackToSystem = nil
		}
		if norm.Transport == "" {
			norm.Transport = "h2"
		}
		if b, err := json.Marshal(norm); err == nil {
			ffSig = string(b)
		}
	}
	if model.IsFirefoxVPNProtocol(fpProto) {
		fpProto = "firefoxvpn"
		fpAddr = ""
		fpSec = ""
	}
	key := strings.Join([]string{
		fpProto,
		fpAddr,
		strconv.Itoa(p.Port),
		p.Settings.UUID,
		p.Settings.Password,
		p.Settings.Method,
		p.Settings.Encryption,
		p.Settings.Flow,
		p.Settings.WGPublicKey,
		strings.ToLower(normalizeNetwork(p.Network)),
		fpSec,
		p.Settings.Path,
		p.Settings.ServiceName,
		p.Settings.Authority,
		p.Settings.Mode,
		p.Settings.Seed,
		p.Settings.SNI,
		p.Settings.PublicKey,
		p.Settings.ShortID,
		p.Settings.MLDSA65Verify,
		p.Settings.ECHConfigList,
		p.Settings.VerifyPeerCertByName,
		p.Settings.PinnedPeerCertSha256,
		p.Settings.Obfs,
		p.Settings.ObfsPassword,
		p.Settings.HyUDPHopPorts,
		p.Settings.HyCore,
		p.Settings.ExtraJSON,
		p.Settings.XHTTPRawJSON,
		p.Settings.FinalMaskJSON,
		p.Settings.DialMode,
		aetherSig,
		hySig,
		dnsSig,
		psiSig,
		ffSig,
	}, "|")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

func normalizeNetwork(netName string) string {
	n := strings.ToLower(strings.TrimSpace(netName))
	if n == "splithttp" {
		return "xhttp"
	}
	if n == "" {
		return "tcp"
	}
	return n
}

func parseBoolQuery(vals ...string) bool {
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t == "1" || strings.EqualFold(t, "true") {
			return true
		}
	}
	return false
}

func decodeJSONParam(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if json.Valid([]byte(s)) {
		return s
	}
	// Handle double-percent-encoded JSON query params occasionally emitted by subscription panels.
	if unesc, err := url.QueryUnescape(s); err == nil {
		unesc = strings.TrimSpace(unesc)
		if json.Valid([]byte(unesc)) {
			return unesc
		}
	}
	// Handle base64-encoded JSON payloads if provided.
	if dec, err := decodeBase64Flexible(s); err == nil {
		dec = strings.TrimSpace(dec)
		if (strings.HasPrefix(dec, "{") || strings.HasPrefix(dec, "[")) && json.Valid([]byte(dec)) {
			return dec
		}
	}
	return s
}

func applyCommonQuery(q url.Values, network string, ps *model.ProfileSettings) {
	ps.SNI = firstNonEmpty(q.Get("sni"), ps.SNI)
	ps.Fingerprint = firstNonEmpty(q.Get("fp"), ps.Fingerprint)
	ps.PublicKey = firstNonEmpty(q.Get("pbk"), ps.PublicKey)
	ps.ShortID = firstNonEmpty(q.Get("sid"), ps.ShortID)
	ps.SpiderX = firstNonEmpty(q.Get("spx"), ps.SpiderX)
	ps.MLDSA65Verify = firstNonEmpty(q.Get("pqv"), q.Get("mldsa65Verify"), ps.MLDSA65Verify)
	if alpn := splitCSV(q.Get("alpn")); len(alpn) > 0 {
		ps.ALPN = alpn
	}
	if parseBoolQuery(q.Get("allowInsecure"), q.Get("insecure")) {
		ps.AllowInsecure = true
	}
	ps.ECHConfigList = firstNonEmpty(q.Get("ech"), q.Get("echConfigList"), ps.ECHConfigList)
	ps.ECHForceQuery = firstNonEmpty(q.Get("echForceQuery"), ps.ECHForceQuery)
	ps.VerifyPeerCertByName = firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName"), ps.VerifyPeerCertByName)
	ps.PinnedPeerCertSha256 = firstNonEmpty(q.Get("pcs"), q.Get("pinnedPeerCertSha256"), q.Get("pinSHA256"), ps.PinnedPeerCertSha256)

	ps.Host = firstNonEmpty(q.Get("host"), ps.Host)
	ps.Path = firstNonEmpty(q.Get("path"), ps.Path)
	ps.Mode = firstNonEmpty(q.Get("mode"), ps.Mode)
	ps.ServiceName = firstNonEmpty(q.Get("serviceName"), ps.ServiceName)
	ps.Authority = firstNonEmpty(q.Get("authority"), ps.Authority)
	ps.HeaderType = firstNonEmpty(q.Get("headerType"), ps.HeaderType)
	ps.Seed = firstNonEmpty(q.Get("seed"), ps.Seed)
	if network == "kcp" && ps.Seed == "" && ps.Path != "" {
		ps.Seed = ps.Path
	}

	if extra := decodeJSONParam(q.Get("extra")); extra != "" {
		ps.ExtraJSON = extra
	}
	if xpb := strings.TrimSpace(firstNonEmpty(q.Get("x_padding_bytes"), q.Get("xPaddingBytes"))); xpb != "" {
		ps.XHTTPPaddingBytes = xpb
	}
	if fm := decodeJSONParam(firstNonEmpty(q.Get("fm"), q.Get("finalmask"))); fm != "" {
		ps.FinalMaskJSON = fm
	}
	ps.DialMode = firstNonEmpty(q.Get("dialMode"), q.Get("dial_mode"), ps.DialMode)
	if parseBoolQuery(q.Get("uot")) {
		ps.UOT = true
		if uv, err := strconv.Atoi(strings.TrimSpace(firstNonEmpty(q.Get("uotVersion"), q.Get("UoTVersion")))); err == nil && (uv == 1 || uv == 2) {
			ps.UoTVersion = uv
		}
	}
	if tp, err := strconv.Atoi(strings.TrimSpace(q.Get("testpre"))); err == nil && tp > 0 {
		ps.TestPre = tp
	}
	if ts := splitCSV(q.Get("testseed")); len(ts) >= 4 {
		seedNums := make([]int, 0, 4)
		for _, item := range ts[:4] {
			if n, err := strconv.Atoi(item); err == nil && n >= 0 {
				seedNums = append(seedNums, n)
			}
		}
		if len(seedNums) == 4 {
			ps.TestSeed = seedNums
		}
	}
}

func parseCustomJSON(raw string) (model.Profile, bool) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return model.Profile{}, false
	}
	// Heuristic: must look like an Xray config (has outbounds or remarks).
	if _, hasOut := doc["outbounds"]; !hasOut {
		return model.Profile{}, false
	}
	remark := "Custom Xray JSON"
	if r, ok := doc["remarks"].(string); ok && strings.TrimSpace(r) != "" {
		remark = strings.TrimSpace(r)
	}
	pretty, _ := json.MarshalIndent(doc, "", "  ")
	return model.Profile{
		Remark:   remark,
		Protocol: "custom",
		Network:  "custom",
		Security: "custom",
		IsCustom: true,
		Settings: model.ProfileSettings{
			CustomJSON: string(pretty),
		},
	}, true
}

func parseVLESS(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.Profile{}, err
	}
	uuid := u.User.Username()
	if uuid == "" {
		return model.Profile{}, fmt.Errorf("missing vless uuid")
	}

	q := u.Query()
	network := normalizeNetwork(firstNonEmpty(q.Get("type"), "tcp"))
	security := strings.ToLower(firstNonEmpty(q.Get("security"), "none"))
	remark := decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port))

	ps := model.ProfileSettings{
		UUID:       uuid,
		Encryption: firstNonEmpty(q.Get("encryption"), "none"),
		Flow:       q.Get("flow"),
		Network:    network,
		TLS:        security,
	}
	applyCommonQuery(q, network, &ps)

	return model.Profile{
		Remark:    remark,
		Protocol:  "vless",
		Address:   u.Hostname(),
		Port:      port,
		Network:   network,
		Security:  security,
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

type vmessJSON struct {
	V             any    `json:"v"`
	PS            string `json:"ps"`
	Add           string `json:"add"`
	Port          any    `json:"port"`
	ID            string `json:"id"`
	Aid           any    `json:"aid"`
	Scy           string `json:"scy"`
	Net           string `json:"net"`
	Type          string `json:"type"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	TLS           string `json:"tls"`
	SNI           string `json:"sni"`
	ALPN          string `json:"alpn"`
	FP            string `json:"fp"`
	AllowInsecure any    `json:"allowInsecure"`
	Insecure      any    `json:"insecure"`
	ECH           string `json:"ech"`
	ECHForceQuery string `json:"echForceQuery"`
	VCN           string `json:"vcn"`
	PCS           string `json:"pcs"`
	PBK           string `json:"pbk"`
	SID           string `json:"sid"`
	SPX           string `json:"spx"`
	PQV           string `json:"pqv"`
	Mode          string `json:"mode"`
	Authority     string `json:"authority"`
	Extra         string `json:"extra"`
	FM            string `json:"fm"`
	FinalMask     string `json:"finalmask"`
	DialMode      string `json:"dialMode"`
	DialModeSnake string `json:"dial_mode"`
	Seed          string `json:"seed"`
}

func parseVMess(raw string) (model.Profile, error) {
	payload := strings.TrimSpace(raw[len("vmess://"):])
	// Support both standard v2rayN JSON-in-base64 and URL-style vmess://
	if strings.Contains(payload, "@") && strings.Contains(payload, "?") {
		u, err := url.Parse("vmess://" + payload)
		if err == nil && u.Hostname() != "" {
			port, pErr := parsePort(u.Port(), 443)
			if pErr == nil {
				q := u.Query()
				netName := normalizeNetwork(firstNonEmpty(q.Get("type"), "tcp"))
				sec := strings.ToLower(firstNonEmpty(q.Get("security"), "none"))
				ps := model.ProfileSettings{
					UUID:     u.User.Username(),
					Security: firstNonEmpty(q.Get("encryption"), "auto"),
					Network:  netName,
					TLS:      sec,
				}
				applyCommonQuery(q, netName, &ps)
				return model.Profile{
					Remark:    decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port)),
					Protocol:  "vmess",
					Address:   u.Hostname(),
					Port:      port,
					Network:   netName,
					Security:  sec,
					Settings:  ps,
					ShareLink: raw,
				}, nil
			}
		}
	}

	decoded, err := decodeBase64Flexible(payload)
	if err != nil {
		return model.Profile{}, fmt.Errorf("decode vmess base64: %w", err)
	}
	var vj vmessJSON
	if err := json.Unmarshal([]byte(decoded), &vj); err != nil {
		return model.Profile{}, fmt.Errorf("parse vmess json: %w", err)
	}
	port := anyToInt(vj.Port, 443)
	if vj.Add == "" || vj.ID == "" || port <= 0 {
		return model.Profile{}, fmt.Errorf("incomplete vmess config")
	}

	netName := normalizeNetwork(firstNonEmpty(vj.Net, "tcp"))
	tlsMode := strings.ToLower(strings.TrimSpace(vj.TLS))
	if tlsMode == "" {
		tlsMode = "none"
	}
	remark := strings.TrimSpace(vj.PS)
	if remark == "" {
		remark = fmt.Sprintf("%s:%d", vj.Add, port)
	}

	ps := model.ProfileSettings{
		UUID:                 vj.ID,
		AlterID:              anyToInt(vj.Aid, 0),
		Security:             firstNonEmpty(vj.Scy, "auto"),
		Network:              netName,
		HeaderType:           vj.Type,
		Host:                 vj.Host,
		Path:                 vj.Path,
		Mode:                 vj.Mode,
		Authority:            vj.Authority,
		Seed:                 vj.Seed,
		TLS:                  tlsMode,
		SNI:                  vj.SNI,
		ALPN:                 splitCSV(vj.ALPN),
		Fingerprint:          vj.FP,
		AllowInsecure:        anyToBool(vj.AllowInsecure) || anyToBool(vj.Insecure),
		ECHConfigList:        vj.ECH,
		ECHForceQuery:        vj.ECHForceQuery,
		VerifyPeerCertByName: vj.VCN,
		PinnedPeerCertSha256: vj.PCS,
		PublicKey:            vj.PBK,
		ShortID:              vj.SID,
		SpiderX:              vj.SPX,
		MLDSA65Verify:        vj.PQV,
		ExtraJSON:            decodeJSONParam(vj.Extra),
		FinalMaskJSON:        decodeJSONParam(firstNonEmpty(vj.FM, vj.FinalMask)),
		DialMode:             firstNonEmpty(vj.DialMode, vj.DialModeSnake),
	}
	if netName == "grpc" && vj.Path != "" {
		ps.ServiceName = vj.Path
		if ps.Mode == "" {
			ps.Mode = vj.Type
		}
	}
	if netName == "xhttp" && ps.Mode == "" && vj.Type != "" && vj.Type != "none" {
		ps.Mode = vj.Type
	}
	if netName == "kcp" && ps.Seed == "" && vj.Path != "" {
		ps.Seed = vj.Path
	}

	return model.Profile{
		Remark:    remark,
		Protocol:  "vmess",
		Address:   vj.Add,
		Port:      port,
		Network:   netName,
		Security:  tlsMode,
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

func parseTrojan(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.Profile{}, err
	}
	pass := u.User.Username()
	if pass == "" {
		return model.Profile{}, fmt.Errorf("missing trojan password")
	}
	q := u.Query()
	netName := normalizeNetwork(firstNonEmpty(q.Get("type"), "tcp"))
	sec := strings.ToLower(firstNonEmpty(q.Get("security"), "tls"))
	remark := decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port))

	ps := model.ProfileSettings{
		Password: pass,
		Network:  netName,
		TLS:      sec,
	}
	applyCommonQuery(q, netName, &ps)

	return model.Profile{
		Remark:    remark,
		Protocol:  "trojan",
		Address:   u.Hostname(),
		Port:      port,
		Network:   netName,
		Security:  sec,
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

func parseShadowsocks(raw string) (model.Profile, error) {
	withoutScheme := raw[len("ss://"):]
	remark := ""
	if idx := strings.Index(withoutScheme, "#"); idx >= 0 {
		remark = decodeRemark(withoutScheme[idx+1:], "")
		withoutScheme = withoutScheme[:idx]
	}
	var queryVals url.Values
	if qIdx := strings.Index(withoutScheme, "?"); qIdx >= 0 {
		queryVals, _ = url.ParseQuery(withoutScheme[qIdx+1:])
		withoutScheme = withoutScheme[:qIdx]
	}

	var method, password, host string
	var port int

	if strings.Contains(withoutScheme, "@") {
		// SIP002: userinfo@host:port
		parts := strings.SplitN(withoutScheme, "@", 2)
		userInfo := parts[0]
		hostPort := parts[1]

		if strings.Contains(userInfo, ":") {
			// Plain method:password (common for 2022-blake3-*)
			mp := strings.SplitN(userInfo, ":", 2)
			method, _ = url.PathUnescape(mp[0])
			password, _ = url.PathUnescape(mp[1])
		} else {
			decoded, err := decodeBase64Flexible(userInfo)
			if err != nil {
				return model.Profile{}, fmt.Errorf("decode ss userinfo: %w", err)
			}
			mp := strings.SplitN(decoded, ":", 2)
			if len(mp) != 2 {
				return model.Profile{}, fmt.Errorf("invalid ss userinfo format")
			}
			method, password = mp[0], mp[1]
		}
		h, p, err := splitHostPort(hostPort)
		if err != nil {
			return model.Profile{}, err
		}
		host, port = h, p
	} else {
		// Legacy: base64(method:password@host:port)
		decoded, err := decodeBase64Flexible(withoutScheme)
		if err != nil {
			return model.Profile{}, fmt.Errorf("decode legacy ss: %w", err)
		}
		atIdx := strings.LastIndex(decoded, "@")
		if atIdx < 0 {
			return model.Profile{}, fmt.Errorf("invalid legacy ss payload")
		}
		mp := strings.SplitN(decoded[:atIdx], ":", 2)
		if len(mp) != 2 {
			return model.Profile{}, fmt.Errorf("invalid legacy ss credentials")
		}
		method, password = mp[0], mp[1]
		h, p, err := splitHostPort(decoded[atIdx+1:])
		if err != nil {
			return model.Profile{}, err
		}
		host, port = h, p
	}

	if remark == "" {
		remark = fmt.Sprintf("%s:%d", host, port)
	}

	netName := normalizeNetwork(firstNonEmpty(queryVals.Get("type"), "tcp"))
	sec := strings.ToLower(firstNonEmpty(queryVals.Get("security"), "none"))
	ps := model.ProfileSettings{
		Method:   method,
		Password: password,
		Network:  netName,
		TLS:      sec,
	}
	if len(queryVals) > 0 {
		applyCommonQuery(queryVals, netName, &ps)
	}

	return model.Profile{
		Remark:    remark,
		Protocol:  "shadowsocks",
		Address:   host,
		Port:      port,
		Network:   netName,
		Security:  sec,
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

func parseSocksOrHTTP(raw, proto string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, err
	}
	defPort := 1080
	if proto == "http" {
		defPort = 8080
		if strings.EqualFold(u.Scheme, "https") {
			defPort = 443
		}
	}
	port, err := parsePort(u.Port(), defPort)
	if err != nil {
		return model.Profile{}, err
	}

	user := u.User.Username()
	pass, _ := u.User.Password()
	// v2rayN sometimes encodes user:pass in base64 inside socks://base64@host:port
	if user != "" && pass == "" && !strings.Contains(user, ":") {
		if dec, err := decodeBase64Flexible(user); err == nil && strings.Contains(dec, ":") {
			parts := strings.SplitN(dec, ":", 2)
			user, pass = parts[0], parts[1]
		}
	}

	sec := "none"
	if strings.EqualFold(u.Scheme, "https") {
		sec = "tls"
	}

	return model.Profile{
		Remark:   decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port)),
		Protocol: proto,
		Address:  u.Hostname(),
		Port:     port,
		Network:  "tcp",
		Security: sec,
		Settings: model.ProfileSettings{
			Username: user,
			Password: pass,
			Network:  "tcp",
			TLS:      sec,
		},
		ShareLink: raw,
	}, nil
}

func parseWireGuard(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, err
	}
	port, err := parsePort(u.Port(), 51820)
	if err != nil {
		return model.Profile{}, err
	}
	q := u.Query()
	secretKey, _ := url.PathUnescape(u.User.Username())
	var reserved []int
	for _, s := range splitCSV(q.Get("reserved")) {
		if n, err := strconv.Atoi(s); err == nil {
			reserved = append(reserved, n)
		}
	}
	mtu, _ := strconv.Atoi(q.Get("mtu"))
	if mtu <= 0 {
		mtu = 1420
	}
	keepAlive, _ := strconv.Atoi(firstNonEmpty(q.Get("keepalive"), q.Get("keepAlive")))
	psk := firstNonEmpty(q.Get("psk"), q.Get("presharedkey"), q.Get("preSharedKey"))
	allowedIPs := splitCSV(firstNonEmpty(q.Get("allowedips"), q.Get("allowedIPs")))
	remoteDNS := splitCSV(firstNonEmpty(q.Get("remotedns"), q.Get("remoteDNS"), q.Get("dns")))
	noKernelTun := parseBoolQuery(q.Get("nokerneltun"), q.Get("noKernelTun"))

	return model.Profile{
		Remark:   decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port)),
		Protocol: "wireguard",
		Address:  u.Hostname(),
		Port:     port,
		Network:  "udp",
		Security: "none",
		Settings: model.ProfileSettings{
			WGSecretKey:    secretKey,
			WGPublicKey:    firstNonEmpty(q.Get("publickey"), q.Get("publicKey")),
			WGPresharedKey: psk,
			WGAddress:      splitCSV(q.Get("address")),
			WGAllowedIPs:   allowedIPs,
			WGKeepAlive:    keepAlive,
			WGMTU:          mtu,
			WGReserved:     reserved,
			WGNoKernelTun:  noKernelTun,
			WGRemoteDNS:    remoteDNS,
			TargetStrategy: firstNonEmpty(q.Get("targetStrategy"), q.Get("domainStrategy")),
		},
		ShareLink: raw,
	}, nil
}

func extractHysteriaMultiPort(raw string) (normalized string, firstPort int, multiPortSpec string) {
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx < 0 {
		return raw, 0, ""
	}
	prefix := raw[:schemeIdx+3]
	rest := raw[schemeIdx+3:]

	fragIdx := strings.Index(rest, "#")
	frag := ""
	if fragIdx >= 0 {
		frag = rest[fragIdx:]
		rest = rest[:fragIdx]
	}
	qIdx := strings.Index(rest, "?")
	query := ""
	if qIdx >= 0 {
		query = rest[qIdx:]
		rest = rest[:qIdx]
	}
	slashIdx := strings.Index(rest, "/")
	path := ""
	if slashIdx >= 0 {
		path = rest[slashIdx:]
		rest = rest[:slashIdx]
	}

	userPart := ""
	hostPort := rest
	if atIdx := strings.LastIndex(rest, "@"); atIdx >= 0 {
		userPart = rest[:atIdx+1]
		hostPort = rest[atIdx+1:]
	}

	var host, portSpec string
	if strings.HasPrefix(hostPort, "[") {
		if closeIdx := strings.Index(hostPort, "]"); closeIdx >= 0 {
			host = hostPort[:closeIdx+1]
			after := hostPort[closeIdx+1:]
			if strings.HasPrefix(after, ":") {
				portSpec = after[1:]
			}
		} else {
			return raw, 0, ""
		}
	} else if colonIdx := strings.LastIndex(hostPort, ":"); colonIdx >= 0 && strings.Count(hostPort, ":") == 1 {
		host = hostPort[:colonIdx]
		portSpec = hostPort[colonIdx+1:]
	} else {
		return raw, 0, ""
	}

	if !strings.Contains(portSpec, ",") && !strings.Contains(portSpec, "-") {
		return raw, 0, ""
	}

	// Extract first valid port from e.g. "123,5000-6000" or "20000-50000"
	firstPort = 443
	for _, seg := range strings.Split(portSpec, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if dashIdx := strings.Index(seg, "-"); dashIdx >= 0 {
			if p, err := strconv.Atoi(strings.TrimSpace(seg[:dashIdx])); err == nil && p >= 1 && p <= 65535 {
				firstPort = p
				break
			}
		} else if p, err := strconv.Atoi(seg); err == nil && p >= 1 && p <= 65535 {
			firstPort = p
			break
		}
	}
	rebuilt := prefix + userPart + host + ":" + strconv.Itoa(firstPort) + path + query + frag
	return rebuilt, firstPort, portSpec
}

func parseHysteria2(raw string) (model.Profile, error) {
	normRaw, firstPort, multiPortSpec := extractHysteriaMultiPort(raw)
	u, err := url.Parse(normRaw)
	if err != nil {
		return model.Profile{}, err
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return model.Profile{}, err
	}
	if firstPort > 0 {
		port = firstPort
	}
	q := u.Query()
	upMbps, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(firstNonEmpty(q.Get("upmbps"), q.Get("up")))), "mbps"))
	downMbps, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(strings.ToLower(firstNonEmpty(q.Get("downmbps"), q.Get("down")))), "mbps"))
	udpIdle, _ := strconv.Atoi(q.Get("udpIdleTimeout"))
	maxIdle, _ := strconv.Atoi(q.Get("maxIdleTimeout"))
	keepAlive, _ := strconv.Atoi(q.Get("keepAlivePeriod"))

	auth := u.User.Username()
	if pass, hasPass := u.User.Password(); hasPass {
		auth = auth + ":" + pass
	}

	hopPorts := firstNonEmpty(q.Get("mport"), q.Get("udphopPort"), multiPortSpec)
	obfsType := strings.ToLower(strings.TrimSpace(q.Get("obfs")))

	ps := model.ProfileSettings{
		Password:          auth,
		Network:           "hysteria",
		TLS:               "tls",
		Obfs:              obfsType,
		ObfsPassword:      q.Get("obfs-password"),
		UpMbps:            upMbps,
		DownMbps:          downMbps,
		HyCongestion:      q.Get("congestion"),
		HyUDPIdleTimeout:  udpIdle,
		HyMaxIdleTimeout:  maxIdle,
		HyKeepAlivePeriod: keepAlive,
		HyDisablePMTU:     parseBoolQuery(q.Get("disablePathMTUDiscovery")),
		HyUDPHopPorts:     hopPorts,
		HyUDPHopInterval:  firstNonEmpty(q.Get("udphopInterval"), q.Get("hopInterval")),
	}
	applyCommonQuery(q, "hysteria", &ps)

	var hc *model.HysteriaProfileConfig
	ensureHC := func() *model.HysteriaProfileConfig {
		if hc == nil {
			hc = &model.HysteriaProfileConfig{}
		}
		return hc
	}
	if parseBoolQuery(q.Get("fastOpen"), q.Get("fast_open")) {
		ensureHC().FastOpen = true
	}
	if parseBoolQuery(q.Get("lazy")) {
		ensureHC().Lazy = true
	}
	if bp := strings.TrimSpace(firstNonEmpty(q.Get("bbrProfile"), q.Get("bbr_profile"))); bp != "" {
		ensureHC().BBRProfile = bp
	}
	if minH := strings.TrimSpace(q.Get("minHopInterval")); minH != "" {
		ensureHC().MinHopInterval = minH
	}
	if maxH := strings.TrimSpace(q.Get("maxHopInterval")); maxH != "" {
		ensureHC().MaxHopInterval = maxH
	}
	if gMin, err := strconv.Atoi(strings.TrimSpace(q.Get("geckoMinPacketSize"))); err == nil && gMin > 0 {
		ensureHC().GeckoMinPacketSize = gMin
	}
	if gMax, err := strconv.Atoi(strings.TrimSpace(q.Get("geckoMaxPacketSize"))); err == nil && gMax > 0 {
		ensureHC().GeckoMaxPacketSize = gMax
	}
	if parseBoolQuery(q.Get("disableChromeParrot")) {
		ensureHC().DisableChromeParrot = true
	}
	if parseBoolQuery(q.Get("disableLossCompensation")) {
		ensureHC().DisableLossCompensation = true
	}
	if rm := strings.ToLower(strings.TrimSpace(q.Get("runMode"))); rm == "bridge" || rm == "standalone" {
		ensureHC().RunMode = rm
	}
	if hc != nil {
		ps.Hysteria = hc
	}

	coreParam := strings.ToLower(strings.TrimSpace(q.Get("core")))
	if coreParam == "hysteria" || coreParam == "xray" {
		ps.HyCore = coreParam
	} else if obfsType == "gecko" || (hc != nil && (hc.FastOpen || hc.Lazy || hc.BBRProfile != "" || hc.MinHopInterval != "" || hc.DisableChromeParrot)) {
		ps.HyCore = "hysteria"
	}

	return model.Profile{
		Remark:    decodeRemark(u.Fragment, fmt.Sprintf("%s:%d", u.Hostname(), port)),
		Protocol:  "hysteria2",
		Address:   u.Hostname(),
		Port:      port,
		Network:   "hysteria",
		Security:  "tls",
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

func parseRealm(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, fmt.Errorf("invalid realm URI: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return model.Profile{}, fmt.Errorf("realm URI missing rendezvous host")
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		port = 443
	}
	baseURI := raw
	if idx := strings.Index(baseURI, "#"); idx >= 0 {
		baseURI = baseURI[:idx]
	}
	fallbackRemark := "Realm P2P (" + host + ")"
	if p := strings.Trim(u.Path, "/"); p != "" {
		fallbackRemark = "Realm (" + p + ")"
	}
	return model.Profile{
		Remark:   decodeRemark(u.Fragment, fallbackRemark),
		Protocol: "hysteria2",
		Address:  host,
		Port:     port,
		Network:  "hysteria",
		Security: "tls",
		Settings: model.ProfileSettings{
			Network: "hysteria",
			TLS:     "tls",
			HyCore:  "hysteria",
			Hysteria: &model.HysteriaProfileConfig{
				ServerOverride: baseURI,
			},
		},
		ShareLink: raw,
	}, nil
}

// parseAether parses PattNG-compatible aether:// URIs (ignoring Tor/Psiphon options).
func parseAether(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, fmt.Errorf("invalid aether URI: %w", err)
	}
	q := u.Query()

	proto := strings.ToLower(strings.TrimSpace(q.Get("protocol")))
	switch proto {
	case "", "masque":
		proto = "masque"
	case "wg", "wireguard", "warp":
		proto = "wg"
	case "gool", "gool-classic", "wiw", "warp-in-warp":
		proto = "gool"
	case "wg-over-masque":
		proto = "wg-over-masque"
	case "mim", "masque-in-masque":
		proto = "mim"
	default:
		proto = "masque"
	}

	transport := strings.ToLower(strings.TrimSpace(q.Get("transport")))
	if transport != "h2" {
		transport = "h3"
	}
	scanMode := strings.ToLower(strings.TrimSpace(q.Get("scan")))
	if scanMode == "stealth" {
		scanMode = "verified"
	}
	switch scanMode {
	case "turbo", "balanced", "thorough", "verified", "ironclad":
	default:
		scanMode = "balanced"
	}
	noize := strings.ToLower(strings.TrimSpace(q.Get("noize")))
	switch noize {
	case "auto", "off", "light", "firewall", "balanced", "gfw", "aggressive":
	default:
		noize = "auto"
	}
	ipVer := strings.ToLower(strings.TrimSpace(q.Get("ip")))
	switch ipVer {
	case "v4", "v6", "both":
	default:
		ipVer = "v4"
	}

	overMasque := proto == "masque" || proto == "mim" || proto == "wg-over-masque"
	if overMasque && transport == "h2" {
		noize = "auto"
	}

	masqueSNI := strings.TrimSpace(firstNonEmpty(q.Get("sni"), q.Get("masque_sni")))
	if strings.EqualFold(masqueSNI, "auto") {
		masqueSNI = ""
	}
	fp := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("fingerprint"), q.Get("fp"))))
	if fp == "chrome" {
		fp = ""
	}
	handshakeVia := strings.TrimSpace(q.Get("handshake_via"))
	if len(handshakeVia) == 2 &&
		((handshakeVia[0] >= 'a' && handshakeVia[0] <= 'z') || (handshakeVia[0] >= 'A' && handshakeVia[0] <= 'Z')) &&
		((handshakeVia[1] >= 'a' && handshakeVia[1] <= 'z') || (handshakeVia[1] >= 'A' && handshakeVia[1] <= 'Z')) {
		handshakeVia = strings.ToUpper(handshakeVia)
	}
	nat64 := strings.TrimSpace(q.Get("nat64"))
	if strings.EqualFold(nat64, "auto") {
		nat64 = ""
	}
	opener := strings.ToLower(strings.TrimSpace(q.Get("opener")))
	switch opener {
	case "stun", "quic-v2":
	case "off", "none":
		opener = "off"
	default:
		opener = ""
	}

	ac := &model.AetherProfileConfig{
		Protocol:       proto,
		Transport:      transport,
		HandshakeVia:   handshakeVia,
		NAT64:          nat64,
		Opener:         opener,
		NoQuicV2:       parseBoolQuery(q.Get("no_quic_v2")),
		ScanMode:       scanMode,
		Noize:          noize,
		IPVersion:      ipVer,
		OuterEndpoint:  strings.TrimSpace(q.Get("outer")),
		InnerEndpoint:  strings.TrimSpace(q.Get("inner")),
		H2Peer:         strings.TrimSpace(q.Get("h2_peer")),
		MasqueSNI:      masqueSNI,
		TLSVerify:      parseBoolQuery(q.Get("tls_verify")),
		Insecure:       parseBoolQuery(q.Get("insecure")),
		Fingerprint:    fp,
		Fragment:       parseBoolQuery(q.Get("fragment")),
		FragmentSize:   strings.TrimSpace(firstNonEmpty(q.Get("fragment_size"), q.Get("fsize"))),
		FragmentDelay:  strings.TrimSpace(firstNonEmpty(q.Get("fragment_delay"), q.Get("fdelay"))),
		ECH:            parseBoolQuery(q.Get("ech")),
		ECHConfig:      strings.TrimSpace(q.Get("ech_config")),
		ECHDNS:         strings.TrimSpace(q.Get("ech_dns")),
		ECHDomain:      strings.TrimSpace(q.Get("ech_domain")),
		DNS:            strings.TrimSpace(q.Get("dns")),
		ExitLoc:        strings.ToUpper(strings.TrimSpace(q.Get("exit_loc"))),
		NoProfileRetry: parseBoolQuery(q.Get("no_profile_retry")),
		NoDataCheck:    parseBoolQuery(q.Get("no_data_check")),
		Perf:           strings.ToLower(strings.TrimSpace(q.Get("perf"))),
		Team:           strings.TrimSpace(firstNonEmpty(q.Get("team"), q.Get("zt_team"))),
		Gateway:        parseBoolQuery(q.Get("gateway")),
		APIAddress:     strings.TrimSpace(q.Get("api_address")),
		APISNI:         strings.TrimSpace(q.Get("api_sni")),
		APIHost:        strings.TrimSpace(q.Get("api_host")),
		RouteBlock:     strings.TrimSpace(q.Get("route_block")),
		RouteDirect:    strings.TrimSpace(q.Get("route_direct")),
	}
	if qrStr := strings.TrimSpace(q.Get("quick_reconnect")); qrStr != "" {
		v := parseBoolQuery(qrStr)
		if !v {
			ac.QuickReconnect = &v
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("keepalive"))); err == nil && n > 0 {
		ac.Keepalive = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("exit_loc_secs"))); err == nil && n > 0 {
		ac.ExitLocSecs = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("validate_secs"))); err == nil && n > 0 {
		ac.ValidateSecs = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("startup_secs"))); err == nil && n > 0 {
		ac.StartupSecs = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("reconnect_secs"))); err == nil && n > 0 {
		ac.ReconnectSecs = n
	}

	if psiMode := strings.ToLower(strings.TrimSpace(q.Get("psiphon"))); psiMode == "chain" || psiMode == "reverse" || psiMode == "only" {
		ac.PsiphonMode = psiMode
		pc := parsePsiphonQuery(q, "psiphon_")
		if pc != nil {
			ac.Psiphon = pc
		}
	}

	var addr string
	var port int
	twoHops := proto == "gool" || proto == "mim" || proto == "wg-over-masque"
	if !twoHops && u.Hostname() != "" {
		addr = u.Hostname()
		if p, err := parsePort(u.Port(), 0); err == nil {
			port = p
		}
	}

	ps := model.ProfileSettings{
		Aether:        ac,
		FinalMaskJSON: decodeJSONParam(firstNonEmpty(q.Get("fm"), q.Get("finalmask"))),
	}

	netLabel := proto
	if proto == "masque" || proto == "mim" || proto == "wg-over-masque" {
		netLabel = proto + "-" + transport
	}
	secLabel := "warp"
	if ac.ECH {
		secLabel = "ech"
	}

	return model.Profile{
		Remark:    decodeRemark(u.Fragment, "Aether "+strings.ToUpper(proto)),
		Protocol:  "aether",
		Address:   addr,
		Port:      port,
		Network:   netLabel,
		Security:  secLabel,
		Settings:  ps,
		ShareLink: raw,
	}, nil
}

func parsePsiphonQuery(q url.Values, prefix string) *model.PsiphonProfileConfig {
	pc := &model.PsiphonProfileConfig{
		RunMode:              strings.ToLower(strings.TrimSpace(q.Get(prefix + "run_mode"))),
		Region:               strings.ToUpper(strings.TrimSpace(q.Get(prefix + "region"))),
		Mode:                 strings.ToLower(strings.TrimSpace(q.Get(prefix + "mode"))),
		CDNIPs:               strings.TrimSpace(q.Get(prefix + "cdn_ips")),
		CDNSNI:               strings.TrimSpace(q.Get(prefix + "cdn_sni")),
		ServerListURL:        strings.TrimSpace(q.Get(prefix + "server_list_url")),
		PropagationChannelID: strings.TrimSpace(q.Get(prefix + "propagation_channel_id")),
		SponsorID:            strings.TrimSpace(q.Get(prefix + "sponsor_id")),
	}
	if setsRaw := strings.TrimSpace(q.Get(prefix + "cdn_sets")); setsRaw != "" {
		for _, s := range strings.Split(setsRaw, ",") {
			if t := strings.TrimSpace(s); t != "" {
				pc.CDNSets = append(pc.CDNSets, t)
			}
		}
	}
	if lpRaw := strings.TrimSpace(q.Get(prefix + "limit_protocols")); lpRaw != "" {
		for _, s := range strings.Split(lpRaw, ",") {
			if t := strings.TrimSpace(s); t != "" {
				pc.LimitProtocols = append(pc.LimitProtocols, t)
			}
		}
	}
	if dt := strings.TrimSpace(q.Get(prefix + "disable_tactics")); dt != "" {
		v := parseBoolQuery(dt)
		pc.DisableTactics = &v
	}
	if ub := strings.TrimSpace(q.Get(prefix + "use_builtin_cdn_spec")); ub != "" {
		v := parseBoolQuery(ub)
		pc.UseBuiltInCDNSpec = &v
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get(prefix + "ready_secs"))); err == nil && n > 0 {
		pc.ReadyTimeoutSecs = n
	}
	if pc.RunMode == "" && pc.Region == "" && pc.Mode == "" && len(pc.CDNSets) == 0 &&
		pc.CDNIPs == "" && pc.CDNSNI == "" && len(pc.LimitProtocols) == 0 &&
		pc.DisableTactics == nil && pc.UseBuiltInCDNSpec == nil && pc.ReadyTimeoutSecs == 0 &&
		pc.ServerListURL == "" && pc.PropagationChannelID == "" && pc.SponsorID == "" {
		return nil
	}
	return pc
}

func parsePsiphon(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, fmt.Errorf("invalid psiphon URI: %w", err)
	}
	q := u.Query()
	pc := parsePsiphonQuery(q, "")
	if pc == nil {
		pc = &model.PsiphonProfileConfig{Mode: "auto"}
	}
	if pc.Mode == "" {
		pc.Mode = "auto"
	}
	if pc.Region == "" && u.Hostname() != "" && len(u.Hostname()) == 2 {
		pc.Region = strings.ToUpper(u.Hostname())
	}
	fallback := "Psiphon"
	if pc.Region != "" {
		fallback = "Psiphon " + pc.Region
	}
	return model.Profile{
		Remark:   decodeRemark(u.Fragment, fallback),
		Protocol: "psiphon",
		Network:  pc.Mode,
		Security: "psiphon",
		Settings: model.ProfileSettings{
			Psiphon: pc,
		},
		ShareLink: raw,
	}, nil
}

func parseFirefoxVPN(raw string) (model.Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return model.Profile{}, fmt.Errorf("invalid firefoxvpn URI: %w", err)
	}
	q := u.Query()
	fc := &model.FirefoxVPNProfileConfig{
		SelectionMode:     strings.ToLower(strings.TrimSpace(q.Get("mode"))),
		Country:           strings.ToUpper(strings.TrimSpace(q.Get("country"))),
		Transport:         strings.ToLower(strings.TrimSpace(q.Get("transport"))),
		IPVersion:         strings.ToLower(strings.TrimSpace(q.Get("ip"))),
		IdleSleep:         strings.TrimSpace(q.Get("idle")),
		HelloSplit:        strings.ToLower(strings.TrimSpace(q.Get("split"))),
		APIRelay:          strings.TrimSpace(q.Get("relay")),
		APIRelayECH:       strings.ToLower(strings.TrimSpace(q.Get("ech"))),
		APIRelayECHConfig: strings.TrimSpace(q.Get("ech_cfg")),
	}
	if fc.APIRelay != "" || parseBoolQuery(q.Get("relay_on")) {
		fc.APIRelayEnabled = parseBoolQuery(q.Get("relay_on"))
		if q.Get("relay_on") == "" && fc.APIRelay != "" {
			fc.APIRelayEnabled = true
		}
	}
	if sr := strings.TrimSpace(q.Get("shared_relay")); sr != "" {
		v := parseBoolQuery(sr)
		fc.SharedRelayEnabled = &v
	}
	if w := strings.TrimSpace(q.Get("warp")); w != "" {
		v := parseBoolQuery(w)
		fc.WarpEnabled = &v
	}
	fc.WarpAlways = parseBoolQuery(q.Get("warp_always"))
	fc.WarpOnly = parseBoolQuery(q.Get("warp_only"))
	if df := strings.TrimSpace(q.Get("dns_fallback")); df != "" {
		v := parseBoolQuery(df)
		fc.DNSFallbackToSystem = &v
	}
	if dnsCSV := splitCSV(q.Get("dns")); len(dnsCSV) > 0 {
		fc.DNSServers = dnsCSV
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("upconns"))); err == nil && n > 0 {
		fc.UpstreamConnections = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("maxconns"))); err == nil && n >= 0 && q.Get("maxconns") != "" {
		fc.MaxConnections = n
	}
	if th, err := strconv.ParseFloat(strings.TrimSpace(q.Get("threshold")), 64); err == nil && th >= 50 && th <= 100 {
		fc.SwitchThresholdPercent = th
	}

	userToken := strings.TrimSpace(u.User.Username())
	host := strings.TrimSpace(u.Hostname())
	portNum, _ := parsePort(u.Port(), 443)
	if host == "" {
		host = "vpn.mozilla.org"
	}

	if fc.SelectionMode == "" {
		switch {
		case strings.EqualFold(userToken, "fastest"):
			fc.SelectionMode = "fastest"
		case strings.EqualFold(userToken, "recommended") || strings.EqualFold(userToken, "rec"):
			fc.SelectionMode = "recommended"
		case len(userToken) == 2:
			fc.SelectionMode = "country"
			if fc.Country == "" {
				fc.Country = strings.ToUpper(userToken)
			}
		case host != "" && !strings.EqualFold(host, "vpn.mozilla.org"):
			fc.SelectionMode = "server"
			fc.Server = fmt.Sprintf("%s:%d", host, portNum)
		default:
			fc.SelectionMode = "fastest"
		}
	}
	if fc.SelectionMode == "country" && fc.Country == "" && len(userToken) == 2 {
		fc.Country = strings.ToUpper(userToken)
	}
	if fc.SelectionMode == "server" && fc.Server == "" && host != "" {
		fc.Server = fmt.Sprintf("%s:%d", host, portNum)
	}
	if fc.Transport == "" {
		fc.Transport = "h2"
	}

	fallbackRemark := "Firefox VPN"
	switch fc.SelectionMode {
	case "fastest":
		fallbackRemark = "Firefox VPN (Fastest)"
	case "recommended":
		fallbackRemark = "Firefox VPN (Recommended)"
	case "country":
		if fc.Country != "" {
			fallbackRemark = "Firefox VPN " + fc.Country
		}
	case "server":
		if fc.Server != "" {
			fallbackRemark = "Firefox VPN " + fc.Server
		}
	}

	secLabel := fc.SelectionMode
	if fc.SelectionMode == "country" && fc.Country != "" {
		secLabel = fc.Country
	}

	return model.Profile{
		Remark:   decodeRemark(u.Fragment, fallbackRemark),
		Protocol: "firefoxvpn",
		Address:  host,
		Port:     portNum,
		Network:  fc.Transport,
		Security: secLabel,
		Settings: model.ProfileSettings{
			FirefoxVPN: fc,
		},
		ShareLink: raw,
	}, nil
}

func decodeBase64Flexible(s string) (string, error) {
	clean := strings.TrimSpace(s)
	clean = strings.ReplaceAll(clean, "\n", "")
	clean = strings.ReplaceAll(clean, "\r", "")
	clean = strings.ReplaceAll(clean, " ", "")

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil {
			return string(b), nil
		}
	}
	// Try padding to multiple of 4
	if mod := len(clean) % 4; mod != 0 {
		padded := clean + strings.Repeat("=", 4-mod)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(padded); err == nil {
				return string(b), nil
			}
		}
	}
	return "", fmt.Errorf("invalid base64 payload")
}

func parsePort(portStr string, fallback int) (int, error) {
	if portStr == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return p, nil
}

func splitHostPort(hp string) (string, int, error) {
	hp = strings.TrimSuffix(hp, "/")
	u, err := url.Parse("tcp://" + hp)
	if err != nil || u.Hostname() == "" {
		return "", 0, fmt.Errorf("invalid host:port %q", hp)
	}
	p, err := parsePort(u.Port(), 0)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("invalid port in %q", hp)
	}
	return u.Hostname(), p, nil
}

func decodeRemark(rawFrag, fallback string) string {
	if rawFrag == "" {
		return fallback
	}
	if unesc, err := url.QueryUnescape(rawFrag); err == nil && strings.TrimSpace(unesc) != "" {
		return strings.TrimSpace(unesc)
	}
	return strings.TrimSpace(rawFrag)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func anyToInt(v any, fallback int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return fallback
}

func anyToBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case string:
		return x == "1" || strings.EqualFold(strings.TrimSpace(x), "true")
	}
	return false
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
