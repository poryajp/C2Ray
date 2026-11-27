package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"c2ray/internal/model"
)

// RouteTestResult describes how Xray routing will handle a target domain or IP.
type RouteTestResult struct {
	Target      string `json:"target"`
	OutboundTag string `json:"outbound_tag"`
	MatchedRule string `json:"matched_rule"`
	Reason      string `json:"reason"`
	Mode        string `json:"mode"`
	GeoLoaded   bool   `json:"geo_loaded"`
}

// TestRoute evaluates active routing mode, rules, and geosite.dat/geoip.dat against target.
func TestRoute(
	target, portStr, network string,
	settings model.AppSettings,
	rules []model.RoutingRule,
	assetsDir string,
) RouteTestResult {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	if idx := strings.Index(target, "/"); idx >= 0 {
		target = target[:idx]
	}
	if h, p, err := net.SplitHostPort(target); err == nil {
		target = h
		if portStr == "" {
			portStr = p
		}
	}
	target = strings.Trim(target, "[]")
	mode := strings.ToLower(strings.TrimSpace(settings.Routing.Mode))
	if mode == "" {
		mode = "rule"
	}
	geoReady := hasGeoFiles(assetsDir)

	if mode == "direct" {
		return RouteTestResult{
			Target:      target,
			OutboundTag: "direct",
			MatchedRule: "Routing Mode: Direct",
			Reason:      "Global direct mode routes all traffic directly",
			Mode:        mode,
			GeoLoaded:   geoReady,
		}
	}
	if mode == "global" {
		return RouteTestResult{
			Target:      target,
			OutboundTag: "proxy",
			MatchedRule: "Routing Mode: Global",
			Reason:      "Global proxy mode routes all traffic through proxy",
			Mode:        mode,
			GeoLoaded:   geoReady,
		}
	}

	parsedIP := net.ParseIP(target)
	domainLower := strings.ToLower(target)
	reqPort, _ := strconv.Atoi(strings.TrimSpace(portStr))
	reqNet := strings.ToLower(strings.TrimSpace(network))

	activeRules := rules
	if len(activeRules) == 0 {
		if geoReady {
			activeRules = []model.RoutingRule{
				{Name: "Default Private LAN", Enabled: true, OutboundTag: "direct", IPs: []string{"geoip:private"}},
				{Name: "Default Iran Domains", Enabled: true, OutboundTag: "direct", Domains: []string{"geosite:ir"}},
				{Name: "Default Iran IPs", Enabled: true, OutboundTag: "direct", IPs: []string{"geoip:ir"}},
			}
		} else {
			activeRules = []model.RoutingRule{
				{Name: "Default Private LAN", Enabled: true, OutboundTag: "direct", IPs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"}},
			}
		}
	}

	geoCache := loadGeoCache(assetsDir)

	for _, rule := range activeRules {
		if !rule.Enabled {
			continue
		}
		if rule.Network != "" && reqNet != "" && !strings.Contains(strings.ToLower(rule.Network), reqNet) {
			continue
		}
		if rule.Ports != "" && reqPort > 0 && !matchPortSpec(reqPort, rule.Ports) {
			continue
		}

		// A rule with domains AND ips requires both in Xray; most rules have one.
		if len(rule.Domains) > 0 {
			if !geoReady && containsGeoPrefix(rule.Domains) {
				continue
			}
			if parsedIP != nil {
				continue
			}
			if reason, ok := matchDomainList(domainLower, rule.Domains, geoCache); ok {
				if len(rule.IPs) == 0 {
					return RouteTestResult{
						Target:      target,
						OutboundTag: rule.OutboundTag,
						MatchedRule: rule.Name,
						Reason:      reason,
						Mode:        mode,
						GeoLoaded:   geoReady,
					}
				}
			} else {
				continue
			}
		}

		if len(rule.IPs) > 0 {
			if !geoReady && containsGeoPrefix(rule.IPs) {
				continue
			}
			if parsedIP == nil {
				continue
			}
			if reason, ok := matchIPList(parsedIP, rule.IPs, geoCache); ok {
				return RouteTestResult{
					Target:      target,
					OutboundTag: rule.OutboundTag,
					MatchedRule: rule.Name,
					Reason:      reason,
					Mode:        mode,
					GeoLoaded:   geoReady,
				}
			}
		}
	}

	return RouteTestResult{
		Target:      target,
		OutboundTag: "proxy",
		MatchedRule: "Default Outbound (First Outbound)",
		Reason:      "No routing rule matched — falls through to primary proxy outbound",
		Mode:        mode,
		GeoLoaded:   geoReady,
	}
}

func matchPortSpec(port int, spec string) bool {
	for _, part := range strings.Split(spec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(p, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
		} else if n, err := strconv.Atoi(p); err == nil && n == port {
			return true
		}
	}
	return false
}

func matchDomainList(domain string, patterns []string, gc *geoDataCache) (string, bool) {
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		switch {
		case strings.HasPrefix(lower, "geosite:"):
			code := strings.ToUpper(strings.TrimPrefix(lower, "geosite:"))
			if gc != nil && gc.matchGeoSite(code, domain) {
				return fmt.Sprintf("Matched %s in geosite.dat", p), true
			}
			// Fallback heuristic for .ir TLD if geosite.dat hasn't been downloaded yet
			if code == "IR" && (domain == "ir" || strings.HasSuffix(domain, ".ir")) {
				return "Matched .ir suffix (geosite:ir)", true
			}
		case strings.HasPrefix(lower, "full:"):
			val := strings.TrimPrefix(lower, "full:")
			if domain == val {
				return fmt.Sprintf("Exact domain match (%s)", p), true
			}
		case strings.HasPrefix(lower, "domain:"):
			val := strings.TrimPrefix(lower, "domain:")
			if domain == val || strings.HasSuffix(domain, "."+val) {
				return fmt.Sprintf("Domain suffix match (%s)", p), true
			}
		case strings.HasPrefix(lower, "regexp:"):
			expr := strings.TrimPrefix(p, "regexp:")
			if re, err := regexp.Compile(expr); err == nil && re.MatchString(domain) {
				return fmt.Sprintf("Regex match (%s)", p), true
			}
		case strings.HasPrefix(lower, "keyword:"):
			val := strings.TrimPrefix(lower, "keyword:")
			if strings.Contains(domain, val) {
				return fmt.Sprintf("Keyword match (%s)", p), true
			}
		default:
			if strings.Contains(domain, lower) {
				return fmt.Sprintf("Substring match (%s)", p), true
			}
		}
	}
	return "", false
}

func matchIPList(ip net.IP, patterns []string, gc *geoDataCache) (string, bool) {
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		if strings.HasPrefix(lower, "geoip:") {
			code := strings.ToUpper(strings.TrimPrefix(lower, "geoip:"))
			if code == "PRIVATE" && isPrivateIP(ip) {
				return "Matched private/loopback IP (geoip:private)", true
			}
			if gc != nil && gc.matchGeoIP(code, ip) {
				return fmt.Sprintf("Matched %s in geoip.dat", p), true
			}
			continue
		}
		if strings.Contains(p, "/") {
			if _, ipNet, err := net.ParseCIDR(p); err == nil && ipNet.Contains(ip) {
				return fmt.Sprintf("Matched CIDR %s", p), true
			}
		} else if single := net.ParseIP(p); single != nil && single.Equal(ip) {
			return fmt.Sprintf("Matched IP %s", p), true
		}
	}
	return "", false
}

func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// Lightweight protobuf wire reader for Xray geosite.dat and geoip.dat with mtime caching.
type geoDomainEntry struct {
	typ uint64 // 0=Plain, 1=Regex, 2=RootDomain, 3=Full
	val string
}

type geoDataCache struct {
	mu          sync.RWMutex
	dir         string
	siteMtime   time.Time
	ipMtime     time.Time
	sites       map[string][]geoDomainEntry
	ips         map[string][]*net.IPNet
}

var (
	geoCacheMu sync.Mutex
	geoCaches  = map[string]*geoDataCache{}
)

func loadGeoCache(assetsDir string) *geoDataCache {
	if assetsDir == "" {
		return nil
	}
	geoCacheMu.Lock()
	gc, ok := geoCaches[assetsDir]
	if !ok {
		gc = &geoDataCache{dir: assetsDir}
		geoCaches[assetsDir] = gc
	}
	geoCacheMu.Unlock()
	return gc
}

func (gc *geoDataCache) matchGeoSite(code, domain string) bool {
	gc.ensureGeoSiteLoaded()
	gc.mu.RLock()
	entries := gc.sites[code]
	gc.mu.RUnlock()
	for _, e := range entries {
		v := strings.ToLower(e.val)
		switch e.typ {
		case 0: // Plain / keyword
			if strings.Contains(domain, v) {
				return true
			}
		case 2: // RootDomain (domain:)
			if domain == v || strings.HasSuffix(domain, "."+v) {
				return true
			}
		case 3: // Full (full:)
			if domain == v {
				return true
			}
		case 1: // Regex
			if re, err := regexp.Compile(e.val); err == nil && re.MatchString(domain) {
				return true
			}
		}
	}
	return false
}

func (gc *geoDataCache) matchGeoIP(code string, ip net.IP) bool {
	gc.ensureGeoIPLoaded()
	gc.mu.RLock()
	nets := gc.ips[code]
	gc.mu.RUnlock()
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (gc *geoDataCache) ensureGeoSiteLoaded() {
	p := filepath.Join(gc.dir, "geosite.dat")
	fi, err := os.Stat(p)
	if err != nil {
		return
	}
	gc.mu.RLock()
	fresh := gc.sites != nil && fi.ModTime().Equal(gc.siteMtime)
	gc.mu.RUnlock()
	if fresh {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	parsed := parseGeoSiteDat(raw)
	gc.mu.Lock()
	gc.sites = parsed
	gc.siteMtime = fi.ModTime()
	gc.mu.Unlock()
}

func (gc *geoDataCache) ensureGeoIPLoaded() {
	p := filepath.Join(gc.dir, "geoip.dat")
	fi, err := os.Stat(p)
	if err != nil {
		return
	}
	gc.mu.RLock()
	fresh := gc.ips != nil && fi.ModTime().Equal(gc.ipMtime)
	gc.mu.RUnlock()
	if fresh {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	parsed := parseGeoIPDat(raw)
	gc.mu.Lock()
	gc.ips = parsed
	gc.ipMtime = fi.ModTime()
	gc.mu.Unlock()
}

// GeoSiteList { repeated GeoSite entry = 1; }
// GeoSite { string country_code = 1; repeated Domain domain = 2; }
// Domain { Type type = 1; string value = 2; }
func parseGeoSiteDat(b []byte) map[string][]geoDomainEntry {
	out := make(map[string][]geoDomainEntry)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				break
			}
			b = b[m:]
			code, domains := parseGeoSiteEntry(entryBytes)
			if code != "" {
				out[strings.ToUpper(code)] = append(out[strings.ToUpper(code)], domains...)
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				break
			}
			b = b[m:]
		}
	}
	return out
}

func parseGeoSiteEntry(b []byte) (string, []geoDomainEntry) {
	var code string
	var domains []geoDomainEntry
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return code, domains
			}
			code = s
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			domBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return code, domains
			}
			b = b[m:]
			var d geoDomainEntry
			for len(domBytes) > 0 {
				dn, dt, k := protowire.ConsumeTag(domBytes)
				if k < 0 {
					break
				}
				domBytes = domBytes[k:]
				switch {
				case dn == 1 && dt == protowire.VarintType:
					v, l := protowire.ConsumeVarint(domBytes)
					if l < 0 {
						break
					}
					d.typ = v
					domBytes = domBytes[l:]
				case dn == 2 && dt == protowire.BytesType:
					v, l := protowire.ConsumeString(domBytes)
					if l < 0 {
						break
					}
					d.val = v
					domBytes = domBytes[l:]
				default:
					l := protowire.ConsumeFieldValue(dn, dt, domBytes)
					if l < 0 {
						domBytes = nil
					} else {
						domBytes = domBytes[l:]
					}
				}
			}
			if d.val != "" {
				domains = append(domains, d)
			}
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return code, domains
			}
			b = b[m:]
		}
	}
	return code, domains
}

// GeoIPList { repeated GeoIP entry = 1; }
// GeoIP { string country_code = 1; repeated CIDR cidr = 2; }
// CIDR { bytes ip = 1; uint32 prefix = 2; }
func parseGeoIPDat(b []byte) map[string][]*net.IPNet {
	out := make(map[string][]*net.IPNet)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				break
			}
			b = b[m:]
			code, nets := parseGeoIPEntry(entryBytes)
			if code != "" {
				out[strings.ToUpper(code)] = append(out[strings.ToUpper(code)], nets...)
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				break
			}
			b = b[m:]
		}
	}
	return out
}

func parseGeoIPEntry(b []byte) (string, []*net.IPNet) {
	var code string
	var nets []*net.IPNet
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return code, nets
			}
			code = s
			b = b[m:]
		case num == 2 && typ == protowire.BytesType:
			cidrBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return code, nets
			}
			b = b[m:]
			var ipBytes []byte
			var prefix uint64
			for len(cidrBytes) > 0 {
				cn, ct, k := protowire.ConsumeTag(cidrBytes)
				if k < 0 {
					break
				}
				cidrBytes = cidrBytes[k:]
				switch {
				case cn == 1 && ct == protowire.BytesType:
					v, l := protowire.ConsumeBytes(cidrBytes)
					if l < 0 {
						break
					}
					ipBytes = append([]byte(nil), v...)
					cidrBytes = cidrBytes[l:]
				case cn == 2 && ct == protowire.VarintType:
					v, l := protowire.ConsumeVarint(cidrBytes)
					if l < 0 {
						break
					}
					prefix = v
					cidrBytes = cidrBytes[l:]
				default:
					l := protowire.ConsumeFieldValue(cn, ct, cidrBytes)
					if l < 0 {
						cidrBytes = nil
					} else {
						cidrBytes = cidrBytes[l:]
					}
				}
			}
			if len(ipBytes) == 4 || len(ipBytes) == 16 {
				bits := len(ipBytes) * 8
				if int(prefix) <= bits {
					ip := net.IP(ipBytes)
					mask := net.CIDRMask(int(prefix), bits)
					nets = append(nets, &net.IPNet{IP: ip.Mask(mask), Mask: mask})
				}
			}
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return code, nets
			}
			b = b[m:]
		}
	}
	return code, nets
}
