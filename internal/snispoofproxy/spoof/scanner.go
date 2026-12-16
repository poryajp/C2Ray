package spoof

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultScanUpURL is the Cloudflare endpoint used to verify Stage-2 upload survival.
	DefaultScanUpURL = "https://speed.cloudflare.com/__up"
	// DefaultScanUpBytes is the default 500 KB upload payload size for Stage-2 verification.
	DefaultScanUpBytes int64 = 500000
)

// DefaultScanCandidates returns a curated list of positive/negative controls and
// candidate whitelisted domains for Stage-2 (>62 KB) survival auditing.
func DefaultScanCandidates() []string {
	return []string{
		"cloudflare.com",
		"cdnjs.com",
		"unpkg.com",
		"stackoverflow.com",
		"npmjs.com",
		"nodejs.org",
		"jquery.com",
		"w3.org",
		"icann.org",
		"iana.org",
		"creativecommons.org",
		"sourceforge.net",
		"joomla.org",
		"moodle.org",
		"phpbb.com",
		"prestashop.com",
		"cpanel.net",
		"namecheap.com",
		"dreamhost.com",
		"bluehost.com",
		"hostgator.com",
		"hpanel.hostinger.com",
		"digitalocean.com",
		"shopify.com",
		"oracle.com",
		"ibm.com",
		"zoom.us",
		"anydesk.com",
		"ilovepdf.com",
		"calendly.com",
		"go.grafana.com",
		"mit.edu",
		"cambridge.org",
		"columbia.edu",
		"umich.edu",
		"sciencedirect.com",
		"elsevier.com",
		"wiley.com",
		"tandfonline.com",
		"journals.sagepub.com",
		"doi.org",
		"acm.org",
		"academia.edu",
		"britannica.com",
		"who.int",
		"investopedia.com",
		"ikea.com",
		"lego.com",
		"tgju.org",
		"testmy.net",
	}
}

// SNIScanResult captures Stage-1 and Stage-2 (post-handshake volume) outcomes for one decoy SNI.
type SNIScanResult struct {
	SNI        string
	TargetIP   string
	Verdict    string // STAGE2_PASS, STAGE2_STALL, STAGE2_UP_FAIL, STAGE1_FAIL
	HTTPCode   int
	BytesRead  int64
	WantBytes  int64
	TTFBMs     int64
	TotalMs    int64
	EffMbps    float64
	StreamMbps float64
	UpOK       bool
	UpBytes    int64
	UpMbps     float64
	UpMs       int64
	Err        string
}

// ParseScanCandidate parses either "domain" or an explicit pair "domain=ip" / "domain@ip".
func ParseScanCandidate(raw string) (sni string, explicitIP string) {
	s := strings.TrimSpace(raw)
	for _, sep := range []string{"=", "@"} {
		if idx := strings.Index(s, sep); idx > 0 {
			host := strings.TrimSpace(s[:idx])
			ipStr := strings.TrimSpace(s[idx+1:])
			if ipStr != "" {
				return host, ipStr
			}
		}
	}
	return s, ""
}

// ResolveCandidateIPv4 resolves the first IPv4 (A record) address for a candidate SNI hostname.
func ResolveCandidateIPv4(ctx context.Context, host string, timeout time.Duration) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(dctx, "ip4", host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 A record for %q", host)
}

// dialSOCKS5 establishes a minimal RFC 1928 SOCKS5 CONNECT tunnel using ATYP=0x03 (domain)
// so DNS resolution happens remotely through the proxy (matching curl --socks5-hostname).
func dialSOCKS5(ctx context.Context, proxyAddr, dstAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(dstAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid dst addr %q: %w", dstAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid dst port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid dst host length %d", len(host))
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 %s: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting read: %w", err)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %x", methodResp)
	}

	// 2. CONNECT request: VER=5, CMD=1, RSV=0, ATYP=3 (domain)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, []byte(host)...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect reply read: %w", err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed (rep=0x%02x)", hdr[1])
	}
	var addrSkip int
	switch hdr[3] {
	case 0x01: // IPv4
		addrSkip = 4 + 2
	case 0x04: // IPv6
		addrSkip = 16 + 2
	case 0x03: // Domain
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		addrSkip = int(lb[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported atyp=0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrSkip)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// ScanSingleSNI performs one isolated non-keepalive HTTP/1.1 download through socks5Addr
// and classifies whether the active decoy SNI cleared Stage-2 (>62 KB) volume gating.
func ScanSingleSNI(ctx context.Context, sni, socks5Addr, downURL string, wantBytes int64, timeout time.Duration) SNIScanResult {
	return ScanSingleSNIWithUpload(ctx, sni, socks5Addr, downURL, wantBytes, "", 0, timeout)
}

// ScanSingleSNIWithUpload performs an isolated HTTP/1.1 download check and, when it clears
// Stage-2, follows up with an isolated HTTP/1.1 POST upload check (e.g. 500 KB) through socks5Addr.
func ScanSingleSNIWithUpload(
	ctx context.Context,
	sni, socks5Addr, downURL string,
	wantBytes int64,
	upURL string,
	upBytes int64,
	timeout time.Duration,
) SNIScanResult {
	res := SNIScanResult{
		SNI:       sni,
		WantBytes: wantBytes,
		Verdict:   "STAGE1_FAIL",
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		TLSClientConfig: &stdtls.Config{
			NextProtos: []string{"http/1.1"},
		},
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			return dialSOCKS5(dctx, socks5Addr, addr)
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: timeout}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, downURL, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.TotalMs = time.Since(start).Milliseconds()
		res.Err = compactErr(err)
		return res
	}
	defer resp.Body.Close()

	res.HTTPCode = resp.StatusCode
	res.TTFBMs = time.Since(start).Milliseconds()

	n, rerr := io.Copy(io.Discard, resp.Body)
	res.BytesRead = n
	res.TotalMs = time.Since(start).Milliseconds()

	if res.TotalMs > 0 && n > 0 {
		res.EffMbps = float64(n*8) / (float64(res.TotalMs) / 1000.0) / 1e6
	}
	if dur := res.TotalMs - res.TTFBMs; dur > 10 && n > 0 {
		res.StreamMbps = float64(n*8) / (float64(dur) / 1000.0) / 1e6
	}

	if resp.StatusCode == http.StatusOK && n >= wantBytes && rerr == nil {
		res.Verdict = "STAGE2_PASS"
		if upBytes > 0 && strings.TrimSpace(upURL) != "" {
			runUploadCheck(ctx, &res, socks5Addr, upURL, upBytes, timeout)
		}
		return res
	}
	if n > 0 || resp.StatusCode == http.StatusOK {
		res.Verdict = "STAGE2_STALL"
	} else {
		res.Verdict = "STAGE1_FAIL"
	}
	if rerr != nil {
		res.Err = compactErr(rerr)
	} else if resp.StatusCode != http.StatusOK {
		res.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
	} else if n < wantBytes {
		res.Err = fmt.Sprintf("short read %d/%d", n, wantBytes)
	}
	return res
}

func runUploadCheck(ctx context.Context, res *SNIScanResult, socks5Addr, upURL string, upBytes int64, timeout time.Duration) {
	upCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		TLSClientConfig: &stdtls.Config{
			NextProtos: []string{"http/1.1"},
		},
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			return dialSOCKS5(dctx, socks5Addr, addr)
		},
	}
	defer tr.CloseIdleConnections()

	payload := make([]byte, upBytes)
	req, err := http.NewRequestWithContext(upCtx, http.MethodPost, upURL, bytes.NewReader(payload))
	if err != nil {
		res.Verdict = "STAGE2_UP_FAIL"
		res.Err = "upload: " + err.Error()
		return
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = upBytes

	client := &http.Client{Transport: tr, Timeout: timeout}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.UpMs = time.Since(start).Milliseconds()
		res.Verdict = "STAGE2_UP_FAIL"
		res.Err = "upload: " + compactErr(err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	res.UpMs = time.Since(start).Milliseconds()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.UpOK = true
		res.UpBytes = upBytes
		if res.UpMs > 0 {
			res.UpMbps = float64(upBytes*8) / (float64(res.UpMs) / 1000.0) / 1e6
		}
		return
	}
	res.Verdict = "STAGE2_UP_FAIL"
	res.Err = fmt.Sprintf("upload: HTTP %d", resp.StatusCode)
}

func compactErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout (Stage-2 stall or deadline)"
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 90 {
		return s[:90] + "..."
	}
	return s
}
