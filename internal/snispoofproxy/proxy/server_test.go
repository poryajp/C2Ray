package proxy

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
	"c2ray/internal/snispoofproxy/route"
)

type mockInjector struct {
	mu           sync.Mutex
	registered   []uint16
	unregistered []uint16
	delayClose   time.Duration
	spec         packet.DropSpec
}

func (m *mockInjector) ActiveSpec() packet.DropSpec {
	return m.spec
}

func (m *mockInjector) RegisterFlow(localPort uint16, _ *packet.DropSpec, _ string) <-chan struct{} {
	m.mu.Lock()
	m.registered = append(m.registered, localPort)
	m.mu.Unlock()
	ch := make(chan struct{})
	if m.delayClose > 0 {
		time.AfterFunc(m.delayClose, func() { close(ch) })
	} else {
		close(ch)
	}
	return ch
}

func (m *mockInjector) UnregisterFlow(localPort uint16) {
	m.mu.Lock()
	m.unregistered = append(m.unregistered, localPort)
	m.mu.Unlock()
}

type capConn struct{ buf []byte }

func (c *capConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *capConn) Write(b []byte) (int, error)      { c.buf = append(c.buf, b...); return len(b), io.ErrClosedPipe }
func (c *capConn) Close() error                     { return nil }
func (c *capConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *capConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (c *capConn) SetDeadline(time.Time) error      { return nil }
func (c *capConn) SetReadDeadline(time.Time) error  { return nil }
func (c *capConn) SetWriteDeadline(time.Time) error { return nil }

func TestProxy_LargeClientHelloAndRelay(t *testing.T) {
	// Build a >1000B padded ClientHello (like Chrome/uTLS post-quantum ClientHello)
	largeCH, err := decoy.BuildClientHelloDecoy("target.example", 800)
	if err != nil {
		t.Fatal(err)
	}
	if len(largeCH) <= 1000 {
		t.Fatalf("expected largeCH > 1000 bytes, got %d", len(largeCH))
	}

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	var gotCH atomic.Value
	go func() {
		uc, err := upLn.Accept()
		if err != nil {
			return
		}
		defer uc.Close()
		buf := make([]byte, len(largeCH))
		if _, err := io.ReadFull(uc, buf); err != nil {
			return
		}
		gotCH.Store(buf)
		_, _ = io.Copy(uc, uc)
	}()

	cfg := config.Default()
	cfg.Destinations = map[string]string{"target.example": upLn.Addr().String()}
	cfg.DNS.Enabled = false

	res, err := route.NewResolver(cfg.Destinations, cfg.Fallback, false, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	inj := &mockInjector{delayClose: 15 * time.Millisecond}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, res, inj, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeListener(ctx, ln) }()
	for i := 0; i < 50 && srv.Addr() == nil; i++ {
		time.Sleep(5 * time.Millisecond)
	}

	cc, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Write(append(append([]byte(nil), largeCH...), []byte("PING")...)); err != nil {
		t.Fatal(err)
	}
	_ = cc.(*net.TCPConn).CloseWrite()

	_ = cc.SetReadDeadline(time.Now().Add(2 * time.Second))
	echo, err := io.ReadAll(cc)
	if err != nil {
		t.Fatal(err)
	}
	if string(echo) != "PING" {
		t.Fatalf("echo = %q, want PING", echo)
	}
	_ = cc.Close()

	received, _ := gotCH.Load().([]byte)
	if !bytes.Equal(received, largeCH) {
		t.Fatalf("upstream ClientHello mismatch (got %d, want %d)", len(received), len(largeCH))
	}

	inj.mu.Lock()
	regCount := len(inj.registered)
	unregCount := len(inj.unregistered)
	inj.mu.Unlock()
	if regCount != 1 || unregCount != 1 {
		t.Fatalf("expected 1 register and 1 unregister, got reg=%d unreg=%d", regCount, unregCount)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeListener returned error: %v", err)
	}
}

func TestProxy_NoSNIForwardsRawToFallback(t *testing.T) {
	capC := &capConn{}
	_ = stdtls.Client(capC, &stdtls.Config{ServerName: "", InsecureSkipVerify: true}).Handshake()
	noSNI := capC.buf

	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()

	gotCh := make(chan []byte, 1)
	go func() {
		uc, err := fbLn.Accept()
		if err != nil {
			gotCh <- nil
			return
		}
		defer uc.Close()
		b, _ := io.ReadAll(uc)
		gotCh <- b
	}()

	cfg := config.Default()
	cfg.Fallback = fbLn.Addr().String()
	cfg.DNS.Enabled = false
	res, _ := route.NewResolver(nil, cfg.Fallback, false, time.Second, nil)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := NewServer(cfg, res, &mockInjector{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.ServeListener(ctx, ln) }()
	for i := 0; i < 50 && srv.Addr() == nil; i++ {
		time.Sleep(5 * time.Millisecond)
	}

	cc, _ := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	_, _ = cc.Write(noSNI)
	_ = cc.Close()

	got := <-gotCh
	if !bytes.Equal(got, noSNI) {
		t.Fatalf("fallback bytes mismatch (got %d, want %d)", len(got), len(noSNI))
	}
}

func TestProxy_HybridFragRealMode(t *testing.T) {
	ch, err := decoy.BuildClientHelloDecoy("target.example", 0)
	if err != nil {
		t.Fatal(err)
	}

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	recCountCh := make(chan int, 1)
	reassembledCh := make(chan []byte, 1)
	go func() {
		uc, err := upLn.Accept()
		if err != nil {
			return
		}
		defer uc.Close()
		var body []byte
		recs := 0
		for len(body) < len(ch)-5 {
			var hdr [5]byte
			if _, err := io.ReadFull(uc, hdr[:]); err != nil {
				return
			}
			rl := int(binary.BigEndian.Uint16(hdr[3:5]))
			b := make([]byte, rl)
			if _, err := io.ReadFull(uc, b); err != nil {
				return
			}
			body = append(body, b...)
			recs++
		}
		recCountCh <- recs
		reassembledCh <- body
	}()

	cfg := config.Default()
	cfg.Destinations = map[string]string{"target.example": upLn.Addr().String()}
	cfg.DNS.Enabled = false
	res, _ := route.NewResolver(cfg.Destinations, cfg.Fallback, false, time.Second, nil)

	inj := &mockInjector{
		delayClose: 5 * time.Millisecond,
		spec:       packet.DropSpec{Kind: packet.DropIPOptRR, FragReal: true, Name: "ipopt-rr+frag"},
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := NewServer(cfg, res, inj, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.ServeListener(ctx, ln) }()
	for i := 0; i < 50 && srv.Addr() == nil; i++ {
		time.Sleep(5 * time.Millisecond)
	}

	cc, _ := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	_, _ = cc.Write(ch)
	_ = cc.Close()

	if recs := <-recCountCh; recs != 2 {
		t.Fatalf("expected 2 fragmented TLS records in hybrid mode, got %d", recs)
	}
	if got := <-reassembledCh; !bytes.Equal(got, ch[5:]) {
		t.Fatal("hybrid reassembled ClientHello body mismatch")
	}
}

type mockRotator struct {
	mu       sync.Mutex
	spec     packet.DropSpec
	settleMs int
	picked   int
	outcomes []bool
}

func (m *mockRotator) Pick() (packet.DropSpec, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.picked++
	return m.spec, m.settleMs
}

func (m *mockRotator) RecordOutcome(_ string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outcomes = append(m.outcomes, ok)
}

func TestProxy_SetRotatorAndSetSNIPool(t *testing.T) {
	ch, err := decoy.BuildClientHelloDecoy("target.example", 0)
	if err != nil {
		t.Fatal(err)
	}
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	go func() {
		uc, err := upLn.Accept()
		if err != nil {
			return
		}
		defer uc.Close()
		buf := make([]byte, len(ch))
		_, _ = io.ReadFull(uc, buf)
		_, _ = uc.Write([]byte("OK-RESP"))
	}()

	cfg := config.Default()
	cfg.Destinations = map[string]string{"target.example": upLn.Addr().String()}
	cfg.DNS.Enabled = false
	res, _ := route.NewResolver(cfg.Destinations, cfg.Fallback, false, time.Second, nil)

	inj := &mockInjector{}
	rot := &mockRotator{spec: packet.DropSpec{Kind: packet.DropMD5Sig, Name: "md5sig"}, settleMs: 12}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := NewServer(cfg, res, inj, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.SetRotator(rot)
	srv.SetSNIPool([]string{"custom.example.com"})
	if got := srv.pickDecoySNI(); got != "custom.example.com" {
		t.Fatalf("pickDecoySNI = %q, want custom.example.com", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.ServeListener(ctx, ln) }()
	for i := 0; i < 50 && srv.Addr() == nil; i++ {
		time.Sleep(5 * time.Millisecond)
	}

	cc, _ := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	_, _ = cc.Write(ch)
	_ = cc.(*net.TCPConn).CloseWrite()
	resp, _ := io.ReadAll(cc)
	_ = cc.Close()
	if string(resp) != "OK-RESP" {
		t.Fatalf("resp = %q, want OK-RESP", string(resp))
	}

	time.Sleep(30 * time.Millisecond)
	rot.mu.Lock()
	picked := rot.picked
	outcomes := append([]bool(nil), rot.outcomes...)
	rot.mu.Unlock()
	if picked != 1 || len(outcomes) != 1 || !outcomes[0] {
		t.Fatalf("expected rotator picked=1 outcomes=[true], got picked=%d outcomes=%v", picked, outcomes)
	}
}
