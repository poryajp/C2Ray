package auth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"c2ray/internal/store"
)

func newTestAuthService(t *testing.T) *Service {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "auth_sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(store.NewAuthRepo(st))
	svc.sleepFn = func(context.Context, time.Duration) {}
	return svc
}

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"::1", true},
		{"192.168.1.50", true},
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"fe80::1", true},
		{"fd12:3456:789a::1", true},
		{"::ffff:192.168.1.10", true},
		{"8.8.8.8", false},
		{"198.51.100.1", false},
		{"2001:db8::1", false},
		{"", false},
		{"unknown", false},
	}
	for _, tc := range cases {
		if got := IsPrivateIP(tc.ip); got != tc.want {
			t.Errorf("IsPrivateIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestPublicIPProgressiveLockoutAndEscalation(t *testing.T) {
	svc := newTestAuthService(t)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc.nowFn = func() time.Time { return now }

	if _, err := svc.SetupPassword(context.Background(), "correct-pass"); err != nil {
		t.Fatalf("setup: %v", err)
	}

	pubIP := "203.0.113.55"
	// Strike 1: 3 wrong attempts -> 5m lockout.
	for i := 0; i < 3; i++ {
		if _, err := svc.Login(context.Background(), "wrong", pubIP); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("attempt %d: err=%v, want ErrInvalidPassword", i+1, err)
		}
	}
	err := svc.CheckRateLimit(pubIP)
	var rlErr *RateLimitError
	if !errors.As(err, &rlErr) || rlErr.RetryAfter != 5*time.Minute {
		t.Fatalf("strike 1 lockout = %v, want 5m", err)
	}

	// Advance 6m (past first 5m lock, within 24h decay), 3 more wrong attempts -> 15m lockout.
	now = now.Add(6 * time.Minute)
	for i := 0; i < 3; i++ {
		if _, err := svc.Login(context.Background(), "wrong", pubIP); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("strike 2 attempt %d: err=%v, want ErrInvalidPassword", i+1, err)
		}
	}
	err = svc.CheckRateLimit(pubIP)
	if !errors.As(err, &rlErr) || rlErr.RetryAfter != 15*time.Minute {
		t.Fatalf("strike 2 lockout = %v, want 15m", err)
	}

	// Successful login after lockout resets escalation strikes.
	now = now.Add(16 * time.Minute)
	if _, err := svc.Login(context.Background(), "correct-pass", pubIP); err != nil {
		t.Fatalf("login after lockout: %v", err)
	}
	for i := 0; i < 3; i++ {
		_, _ = svc.Login(context.Background(), "wrong", pubIP)
	}
	err = svc.CheckRateLimit(pubIP)
	if !errors.As(err, &rlErr) || rlErr.RetryAfter != 5*time.Minute {
		t.Fatalf("after reset lockout = %v, want 5m", err)
	}
}

func TestGlobalPublicBudgetDoesNotBlockLAN(t *testing.T) {
	svc := newTestAuthService(t)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc.nowFn = func() time.Time { return now }

	if _, err := svc.SetupPassword(context.Background(), "correct-pass"); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// Trigger 20 failed attempts from distinct public IPs -> global public cooldown.
	for i := 0; i < publicGlobalLimit; i++ {
		ip := "198.51.100." + string(rune('1'+i%9)) + "." + string(rune('1'+i/9))
		_ = svc.RecordFailure("198.51.100." + itoaSimple(i+1))
		_ = ip
	}

	// Another unseen public IP must be blocked for 30s.
	err := svc.CheckRateLimit("203.0.113.200")
	var rlErr *RateLimitError
	if !errors.As(err, &rlErr) || rlErr.RetryAfter != publicGlobalCooldown {
		t.Fatalf("unseen public IP during cooldown = %v, want 30s", err)
	}

	// LAN IP must remain unaffected.
	if _, err := svc.Login(context.Background(), "correct-pass", "192.168.1.50"); err != nil {
		t.Fatalf("LAN login blocked by public global budget: %v", err)
	}
}

func TestSetupPasswordFromIP(t *testing.T) {
	svc := newTestAuthService(t)
	tok := svc.SetupToken()
	if tok == "" {
		t.Fatal("expected initial setup token")
	}

	// Public IP without setup token fails.
	if _, err := svc.SetupPasswordFromIP(context.Background(), "secret123", "", "203.0.113.5"); !errors.Is(err, ErrInvalidSetupToken) {
		t.Fatalf("expected ErrInvalidSetupToken, got %v", err)
	}

	// Public IP with valid token succeeds and clears setup token.
	if _, err := svc.SetupPasswordFromIP(context.Background(), "secret123", tok, "203.0.113.5"); err != nil {
		t.Fatalf("expected setup success with token, got %v", err)
	}
	if svc.SetupToken() != "" {
		t.Fatal("expected setup token to be cleared after setup")
	}
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
