package dnstunnel

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
)

const (
	// DefaultListenPort is the default loopback SOCKS5 port for the DNS tunnel bridge.
	DefaultListenPort = 1839

	EngineCottenDNS = "cottendns"
	EngineMasterDNS = "masterdns"
	EngineStormDNS  = "stormdns"
	EngineSoar      = "soar"
)

// EngineMeta describes a supported DNS tunnel engine.
type EngineMeta struct {
	ID          string
	DisplayName string
	RepoOwner   string
	RepoName    string
	BinBase     string
	AssetPrefix string
	Native      bool
}

var engineCatalog = map[string]EngineMeta{
	EngineCottenDNS: {
		ID:          EngineCottenDNS,
		DisplayName: "CottenDNS",
		RepoOwner:   "WhiteDNS",
		RepoName:    "CottenDNS",
		BinBase:     "cottendns",
		AssetPrefix: "CottenDns_Client_",
	},
	EngineMasterDNS: {
		ID:          EngineMasterDNS,
		DisplayName: "MasterDNS",
		RepoOwner:   "masterking32",
		RepoName:    "MasterDnsVPN",
		BinBase:     "masterdns",
		AssetPrefix: "MasterDnsVPN_Client_",
	},
	EngineStormDNS: {
		ID:          EngineStormDNS,
		DisplayName: "StormDNS",
		RepoOwner:   "nullroute1970",
		RepoName:    "StormDNS",
		BinBase:     "stormdns",
		AssetPrefix: "StormDNS_Client_",
	},
	EngineSoar: {
		ID:          EngineSoar,
		DisplayName: "Soar",
		Native:      true,
	},
}

// AllEngineIDs lists all supported engine IDs in display order.
func AllEngineIDs() []string {
	return []string{EngineSoar, EngineCottenDNS, EngineMasterDNS, EngineStormDNS}
}

// NormalizeEngine normalizes engine aliases to canonical engine IDs.
func NormalizeEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cottendns", "cottondns", "cotten", "cotton", "cottenmax":
		return EngineCottenDNS
	case "masterdns", "masterdnsvpn", "master":
		return EngineMasterDNS
	case "stormdns", "storm":
		return EngineStormDNS
	case "soar":
		return EngineSoar
	default:
		return EngineCottenDNS
	}
}

// GetEngineMeta returns metadata for the given engine ID.
func GetEngineMeta(engine string) (EngineMeta, bool) {
	meta, ok := engineCatalog[NormalizeEngine(engine)]
	return meta, ok
}

// BinaryName returns the OS-specific local binary filename for an external engine.
func BinaryName(engine string) string {
	meta, ok := GetEngineMeta(engine)
	if !ok || meta.Native || meta.BinBase == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return meta.BinBase + ".exe"
	}
	return meta.BinBase
}

// AssetName returns the expected GitHub release asset name and local executable name for an engine and platform.
func AssetName(engine, goos, goarch string) (assetName, binName string, err error) {
	norm := NormalizeEngine(engine)
	meta, ok := GetEngineMeta(norm)
	if !ok || meta.Native {
		return "", "", fmt.Errorf("engine %q does not use an external binary", engine)
	}

	var osArchSuffix string
	switch goos + "/" + goarch {
	case "linux/arm64":
		osArchSuffix = "Linux_ARM64.tar.gz"
	case "linux/amd64":
		osArchSuffix = "Linux_AMD64.tar.gz"
	case "linux/arm":
		osArchSuffix = "Linux_ARMV7.tar.gz"
	case "linux/386":
		osArchSuffix = "Linux_X86.tar.gz"
	case "windows/amd64":
		osArchSuffix = "Windows_AMD64.zip"
	case "windows/arm64":
		osArchSuffix = "Windows_ARM64.zip"
	case "windows/386":
		osArchSuffix = "Windows_X86.zip"
	case "darwin/arm64":
		osArchSuffix = "MacOS_ARM64.tar.gz"
	case "darwin/amd64":
		osArchSuffix = "MacOS_AMD64.tar.gz"
	default:
		return "", "", fmt.Errorf("unsupported platform for %s: %s/%s", meta.DisplayName, goos, goarch)
	}

	localBin := meta.BinBase
	if goos == "windows" {
		localBin += ".exe"
	}
	return meta.AssetPrefix + osArchSuffix, localBin, nil
}

// DefaultSeedResolvers returns a lightweight curated list of public recursive resolvers
// used as a safe fallback when a profile has no resolvers configured and discovery is off.
func DefaultSeedResolvers() []string {
	return []string{
		"1.1.1.1:53",
		"1.0.0.1:53",
		"8.8.8.8:53",
		"8.8.4.4:53",
		"9.9.9.9:53",
		"149.112.112.112:53",
		"208.67.222.222:53",
		"208.67.220.220:53",
		"4.2.2.4:53",
		"94.140.14.14:53",
	}
}

// NormalizeResolver validates and normalizes an IPv4/IPv6 resolver endpoint to host:port.
func NormalizeResolver(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty resolver")
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), 53).String(), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return "", fmt.Errorf("invalid resolver port 0 in %q", raw)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err == nil && host != "" && port != "" {
		return net.JoinHostPort(host, port), nil
	}
	return "", fmt.Errorf("invalid resolver address %q", raw)
}

// NormalizeResolverList deduplicates and normalizes a slice of resolver entries.
func NormalizeResolverList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		norm, err := NormalizeResolver(item)
		if err != nil {
			continue
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}
