package snispoof

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseTargets(t *testing.T) {
	defaults := ParseTargets(nil, "")
	if len(defaults) != len(DefaultTargets) {
		t.Fatalf("expected %d default targets, got %d", len(DefaultTargets), len(defaults))
	}

	raw := `
# comment
https://chess.com/play
http://HCaptcha.com/
unpkg.com, chess.com
static.cloudflareinsights.com.
`
	got := ParseTargets(nil, raw)
	want := []string{"chess.com", "HCaptcha.com", "unpkg.com", "static.cloudflareinsights.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSortResults(t *testing.T) {
	items := []TargetResult{
		{Target: "err.example", Status: "error"},
		{Target: "fail.example", IP: "1.1.1.1", Status: "fail"},
		{Target: "filtered.example", IP: "10.10.34.35", Status: "filtered"},
		{Target: "ok-unverified-slow.example", IP: "2.2.2.2", Status: "ok", LatencyMS: 120},
		{Target: "ok-verified-slow.example", IP: "3.3.3.3", Status: "ok", LatencyMS: 200, IPCheck: &IPCheckResult{Matched: true}},
		{Target: "ok-unverified-fast.example", IP: "4.4.4.4", Status: "ok", LatencyMS: 45},
		{Target: "ok-verified-fast.example", IP: "5.5.5.5", Status: "ok", LatencyMS: 60, IPCheck: &IPCheckResult{Matched: true}},
	}
	SortResults(items)

	wantOrder := []string{
		"ok-verified-fast.example",
		"ok-verified-slow.example",
		"ok-unverified-fast.example",
		"ok-unverified-slow.example",
		"filtered.example",
		"fail.example",
		"err.example",
	}
	for i, want := range wantOrder {
		if items[i].Target != want {
			t.Fatalf("SortResults[%d] = %q, want %q (all=%+v)", i, items[i].Target, want, items)
		}
	}
}

func makeSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestScannerScanEndToEnd(t *testing.T) {
	const fakePublicIP = "203.0.113.42"
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"ip":%q}`, fakePublicIP)
	}))
	defer ipSrv.Close()

	cert := makeSelfSignedCert(t)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			_, _ = fmt.Fprintf(w, "fl=test\nip=%s\nsni=%s\n", fakePublicIP, r.Host)
			return
		}
		http.NotFound(w, r)
	}))
	tlsSrv.TLS.Certificates = []tls.Certificate{cert}
	defer tlsSrv.Close()

	_, portStr, err := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var tlsPort int
	_, _ = fmt.Sscanf(portStr, "%d", &tlsPort)

	var (
		evMu   sync.Mutex
		events []ScanEvent
	)
	scanner := NewScanner(func(ev ScanEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})

	opts := ScanOptions{
		PublicIPURL: ipSrv.URL,
		ResolveIPv4: func(_ context.Context, host string) ([]string, error) {
			switch host {
			case "good.example.com":
				return []string{"10.10.34.35", "127.0.0.1"}, nil
			default:
				return nil, fmt.Errorf("nxdomain")
			}
		},
	}

	ev, err := scanner.Scan(context.Background(), ScanRequest{
		Targets:     []string{"good.example.com", "bad.example.com"},
		Ports:       []int{tlsPort},
		TimeoutSec:  2,
		Retries:     1,
		Concurrency: 2,
	}, opts)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if !ev.Done || ev.Cancelled || ev.Running {
		t.Fatalf("unexpected final event flags: %+v", ev)
	}
	if ev.UserPublicIP != fakePublicIP {
		t.Fatalf("UserPublicIP = %q, want %q", ev.UserPublicIP, fakePublicIP)
	}
	if !ev.SpoofLikelyOpen {
		t.Fatalf("expected SpoofLikelyOpen=true, got false (results=%+v)", ev.Results)
	}
	if len(ev.Results) != 3 {
		t.Fatalf("expected 3 results (10.x filtered, 127.0.0.1 ok, bad error), got %d: %+v", len(ev.Results), ev.Results)
	}

	// First result must be the IP-verified OK entry
	first := ev.Results[0]
	if first.Target != "good.example.com" || first.IP != "127.0.0.1" || first.Status != "ok" {
		t.Fatalf("unexpected first sorted result: %+v", first)
	}
	if first.IPCheck == nil || !first.IPCheck.Matched || first.IPCheck.DetectedIP != fakePublicIP {
		t.Fatalf("expected matched IPCheck, got %+v", first.IPCheck)
	}
	if first.LatencyMS <= 0 {
		t.Fatalf("expected LatencyMS > 0, got %d", first.LatencyMS)
	}
	if ev.Results[1].Status != "filtered" || ev.Results[2].Status != "error" {
		t.Fatalf("unexpected trailing results: %+v", ev.Results[1:])
	}

	evMu.Lock()
	evCount := len(events)
	evMu.Unlock()
	if evCount < 3 {
		t.Fatalf("expected multiple progress events, got %d", evCount)
	}
}

func TestScannerCancel(t *testing.T) {
	scanner := NewScanner(nil)
	started := make(chan struct{})
	var once sync.Once

	opts := ScanOptions{
		ResolveIPv4: func(ctx context.Context, _ string) ([]string, error) {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	done := make(chan ScanEvent, 1)
	go func() {
		enable := false
		ev, _ := scanner.Scan(context.Background(), ScanRequest{
			Targets:       []string{"slow.example.com"},
			EnableIPCheck: &enable,
		}, opts)
		done <- ev
	}()

	<-started
	if !scanner.Cancel() {
		t.Fatal("expected Cancel() to return true while scan running")
	}

	select {
	case ev := <-done:
		if !ev.Cancelled || ev.Done {
			t.Fatalf("expected Cancelled=true Done=false, got %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled scan")
	}
}

func TestCheckIPTraceParsesPlainBody(t *testing.T) {
	// Ensure traceIPRe matches standard Cloudflare trace format.
	m := traceIPRe.FindSubmatch([]byte("fl=29f12\nh=chess.com\nip=198.51.100.7\nts=123\n"))
	if len(m) != 2 || strings.TrimSpace(string(m[1])) != "198.51.100.7" {
		t.Fatalf("unexpected trace match: %q", m)
	}
}
