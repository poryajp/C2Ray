package route

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolver_ConfigIPAndHostnameCaching(t *testing.T) {
	var calls atomic.Int32
	r, err := NewResolver(
		map[string]string{
			"target.example": "104.17.147.22",
			"via-host.example": "chess.com:8443",
		},
		"104.18.137.67:443",
		true,
		2*time.Second,
		func(ctx context.Context, network, host string) ([]net.IP, error) {
			calls.Add(1)
			if host == "chess.com" {
				return []net.IP{net.ParseIP("104.18.137.67")}, nil
			}
			return nil, errors.New("not found")
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	res1, err := r.Resolve(context.Background(), "TARGET.EXAMPLE")
	if err != nil || res1.Address != "104.17.147.22:443" || res1.Source != "config" {
		t.Fatalf("got %+v err=%v", res1, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 DNS calls for IP literal config, got %d", calls.Load())
	}

	// Hostname in config map is resolved once to IPv4 and cached.
	res2, err := r.Resolve(context.Background(), "via-host.example")
	if err != nil || res2.Address != "104.18.137.67:8443" || res2.Source != "config" {
		t.Fatalf("got %+v err=%v", res2, err)
	}
	res3, err := r.Resolve(context.Background(), "via-host.example")
	if err != nil || res3.Address != "104.18.137.67:8443" {
		t.Fatalf("got %+v err=%v", res3, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 DNS call (cached), got %d", calls.Load())
	}
}

func TestResolver_DNSFallbackAndAllFail(t *testing.T) {
	var calls atomic.Int32
	r, err := NewResolver(
		nil,
		"1.1.1.1:443",
		true,
		2*time.Second,
		func(ctx context.Context, network, host string) ([]net.IP, error) {
			calls.Add(1)
			if host == "example.com" {
				return []net.IP{net.ParseIP("104.16.1.1")}, nil
			}
			return nil, errors.New("nxdomain")
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	res1, err := r.Resolve(context.Background(), "example.com")
	if err != nil || res1.Address != "104.16.1.1:443" || res1.Source != "dns" {
		t.Fatalf("got %+v err=%v", res1, err)
	}
	res2, err := r.Resolve(context.Background(), "EXAMPLE.COM")
	if err != nil || res2.Address != "104.16.1.1:443" || res2.Source != "dns-cache" {
		t.Fatalf("got %+v err=%v", res2, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 DNS call, got %d", calls.Load())
	}

	resFB, err := r.Resolve(context.Background(), "missing.example")
	if err != nil || resFB.Address != "1.1.1.1:443" || resFB.Source != "fallback" {
		t.Fatalf("got %+v err=%v", resFB, err)
	}

	rFail, _ := NewResolver(nil, "", false, 2*time.Second, nil)
	if _, err := rFail.Resolve(context.Background(), "missing.example"); err == nil {
		t.Fatal("expected error when DNS disabled and no fallback")
	}
}
