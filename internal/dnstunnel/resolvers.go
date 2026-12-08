package dnstunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"c2ray/internal/model"
)

const (
	defaultMaxExpandedResolvers = 4096
	kevinNetFileName            = "kevinnet_resolvers.txt"
)

var kevinNetSources = []string{
	"https://raw.githubusercontent.com/kamalalhagh/kevinnet-dns/main/data/white_dns_iran.txt",
	"https://raw.githubusercontent.com/kamalalhagh/kevinnet-dns/main/data/public_resolvers.txt",
	"https://raw.githubusercontent.com/getlantern/soar/main/data/resolvers/global.txt",
}

// DatasetInfo summarizes a locally cached resolver dataset such as KevinNet DNS.
type DatasetInfo struct {
	Exists    bool       `json:"exists"`
	Count     int        `json:"count"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	Path      string     `json:"path"`
	Sources   []string   `json:"sources"`
}

// ParseResolversAndCIDRs parses newline/comma/whitespace-separated IPv4, IPv6, host:port,
// and CIDR blocks (e.g. 1.2.3.0/24), expanding CIDRs safely up to maxTotal entries.
func ParseResolversAndCIDRs(rawText string, maxTotal int) (resolvers []string, truncated bool, invalid int) {
	if maxTotal <= 0 {
		maxTotal = defaultMaxExpandedResolvers
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, 64)

	add := func(ap string) bool {
		if len(out) >= maxTotal {
			truncated = true
			return false
		}
		if _, exists := seen[ap]; exists {
			return true
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
		return true
	}

	for _, line := range strings.Split(strings.ReplaceAll(rawText, "\r\n", "\n"), "\n") {
		if hash := strings.IndexByte(line, '#'); hash >= 0 {
			line = line[:hash]
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		}) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if len(out) >= maxTotal {
				truncated = true
				return out, truncated, invalid
			}
			if strings.Contains(tok, "/") {
				prefix, err := netip.ParsePrefix(tok)
				if err != nil {
					invalid++
					continue
				}
				prefix = prefix.Masked()
				isV4 := prefix.Addr().Is4()
				bits := prefix.Bits()
				skipEnds := isV4 && bits <= 30

				// Cap single-CIDR expansion at maxTotal to protect Raspberry Pi memory.
				addr := prefix.Addr()
				first := true
				for prefix.Contains(addr) {
					next := addr.Next()
					isLast := !next.IsValid() || !prefix.Contains(next)
					if !skipEnds || (!first && !isLast) {
						if !add(netip.AddrPortFrom(addr.Unmap(), 53).String()) {
							return out, truncated, invalid
						}
					}
					first = false
					if !next.IsValid() {
						break
					}
					addr = next
				}
				continue
			}

			norm, err := NormalizeResolver(tok)
			if err != nil {
				invalid++
				continue
			}
			if !add(norm) {
				return out, truncated, invalid
			}
		}
	}
	return out, truncated, invalid
}

// GetKevinNetStatus returns presence, count, and timestamp for the local KevinNet dataset.
func GetKevinNetStatus(dnsDir string) DatasetInfo {
	p := filepath.Join(dnsDir, kevinNetFileName)
	info := DatasetInfo{
		Path:    p,
		Sources: append([]string(nil), kevinNetSources...),
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return info
	}
	mod := st.ModTime().UTC()
	info.Exists = true
	info.UpdatedAt = &mod
	info.Count = len(LoadKevinNetResolvers(dnsDir))
	return info
}

// LoadKevinNetResolvers reads and normalizes cached KevinNet resolvers from disk.
func LoadKevinNetResolvers(dnsDir string) []string {
	p := filepath.Join(dnsDir, kevinNetFileName)
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return NormalizeResolverList(lines)
}

// DownloadKevinNetDataset fetches the MIT-licensed KevinNet & Soar resolver datasets,
// normalizes and deduplicates them, and persists them under <dnsDir>/kevinnet_resolvers.txt.
func DownloadKevinNetDataset(ctx context.Context, dnsDir string, client *http.Client, mirrorURL string) (DatasetInfo, []string, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if err := os.MkdirAll(dnsDir, 0o755); err != nil {
		return DatasetInfo{}, nil, err
	}

	var combined strings.Builder
	successCount := 0
	var lastErr error

	for _, src := range kevinNetSources {
		fetchURL := applyMirrorRaw(src, mirrorURL)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "c2ray/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
			lastErr = fmt.Errorf("fetch %s: HTTP %d (%v)", src, resp.StatusCode, readErr)
			continue
		}
		combined.Write(body)
		combined.WriteByte('\n')
		successCount++
	}

	if successCount == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("no resolver dataset sources reachable")
		}
		return DatasetInfo{}, nil, lastErr
	}

	list, _, _ := ParseResolversAndCIDRs(combined.String(), 8192)
	if len(list) == 0 {
		return DatasetInfo{}, nil, fmt.Errorf("downloaded datasets contained no valid resolvers")
	}

	destPath := filepath.Join(dnsDir, kevinNetFileName)
	content := strings.Join(list, "\n") + "\n"
	if err := os.WriteFile(destPath, []byte(content), 0o644); err != nil {
		return DatasetInfo{}, nil, err
	}
	return GetKevinNetStatus(dnsDir), list, nil
}

func applyMirrorRaw(rawURL, mirrorURL string) string {
	m := strings.TrimRight(strings.TrimSpace(mirrorURL), "/")
	if m == "" {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "https://raw.githubusercontent.com/") || strings.HasPrefix(rawURL, "https://github.com/") {
		return m + "/" + rawURL
	}
	return rawURL
}

// MergeProfileResolvers returns a shallow copy of p whose DNSTunnel.Resolvers merges
// shared poolResolvers (if any) with inline profile resolvers.
func MergeProfileResolvers(p model.Profile, poolResolvers []string) model.Profile {
	if p.Settings.DNSTunnel == nil || len(poolResolvers) == 0 {
		return p
	}
	dtCopy := *p.Settings.DNSTunnel
	merged := make([]string, 0, len(poolResolvers)+len(dtCopy.Resolvers))
	merged = append(merged, poolResolvers...)
	merged = append(merged, dtCopy.Resolvers...)
	dtCopy.Resolvers = NormalizeResolverList(merged)
	p.Settings.DNSTunnel = &dtCopy
	return p
}
