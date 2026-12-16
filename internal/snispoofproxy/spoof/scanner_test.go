package spoof

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startMockSOCKS5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [5]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				domLen := int(req[4])
				dom := make([]byte, domLen)
				if _, err := io.ReadFull(conn, dom); err != nil {
					return
				}
				var pbuf [2]byte
				if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
					return
				}
				port := int(binary.BigEndian.Uint16(pbuf[:]))
				dst, err := net.DialTimeout("tcp", net.JoinHostPort(string(dom), strconv.Itoa(port)), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dst, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, dst); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestScanSingleSNI_PassAndStall(t *testing.T) {
	socksAddr := startMockSOCKS5(t)

	// 1. Full 128KB server -> STAGE2_PASS
	passSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 128*1024))
	}))
	defer passSrv.Close()

	resPass := ScanSingleSNI(context.Background(), "www.speedtest.net", socksAddr, passSrv.URL, 128*1024, 5*time.Second)
	if resPass.Verdict != "STAGE2_PASS" || resPass.BytesRead != 128*1024 {
		t.Fatalf("expected STAGE2_PASS 128KB, got %+v", resPass)
	}

	// 2. Stalling server (sends 50KB then hangs past timeout) -> STAGE2_STALL
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(200*1024))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 50*1024))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer stallSrv.Close()

	resStall := ScanSingleSNI(context.Background(), "chess.com", socksAddr, stallSrv.URL, 200*1024, 700*time.Millisecond)
	if resStall.Verdict != "STAGE2_STALL" || resStall.BytesRead < 40*1024 || !strings.Contains(resStall.Err, "timeout") {
		t.Fatalf("expected STAGE2_STALL ~50KB timeout, got %+v", resStall)
	}
}

func TestParseScanCandidate(t *testing.T) {
	cases := []struct {
		raw    string
		wantS  string
		wantIP string
	}{
		{"www.speedtest.net", "www.speedtest.net", ""},
		{" chess.com = 104.18.137.67 ", "chess.com", "104.18.137.67"},
		{"speed.cloudflare.com@162.159.140.220", "speed.cloudflare.com", "162.159.140.220"},
	}
	for _, tc := range cases {
		s, ip := ParseScanCandidate(tc.raw)
		if s != tc.wantS || ip != tc.wantIP {
			t.Fatalf("ParseScanCandidate(%q) = (%q, %q), want (%q, %q)", tc.raw, s, ip, tc.wantS, tc.wantIP)
		}
	}
}

func TestScanSingleSNIWithUpload_PassAndFail(t *testing.T) {
	socksAddr := startMockSOCKS5(t)

	// 1. Both GET (128KB) and POST (64KB) succeed -> STAGE2_PASS with UpOK=true
	passSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			if n != 64*1024 {
				http.Error(w, "short body", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 128*1024))
	}))
	defer passSrv.Close()

	resPass := ScanSingleSNIWithUpload(context.Background(), "www.speedtest.net", socksAddr, passSrv.URL, 128*1024, passSrv.URL, 64*1024, 5*time.Second)
	if resPass.Verdict != "STAGE2_PASS" || !resPass.UpOK || resPass.UpBytes != 64*1024 {
		t.Fatalf("expected STAGE2_PASS with UpOK=true, got %+v", resPass)
	}

	// 2. GET succeeds (128KB), POST hangs past timeout -> STAGE2_UP_FAIL
	upFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 128*1024))
	}))
	defer upFailSrv.Close()

	resUpFail := ScanSingleSNIWithUpload(context.Background(), "www.speedtest.net", socksAddr, upFailSrv.URL, 128*1024, upFailSrv.URL, 64*1024, 600*time.Millisecond)
	if resUpFail.Verdict != "STAGE2_UP_FAIL" || resUpFail.UpOK || !strings.Contains(resUpFail.Err, "upload:") {
		t.Fatalf("expected STAGE2_UP_FAIL with upload error, got %+v", resUpFail)
	}
}
