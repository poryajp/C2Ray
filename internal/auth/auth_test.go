package auth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"c2ray/internal/store"
)

func TestAuthLifecycleAndRateLimit(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	svc := NewService(store.NewAuthRepo(st))
	now := time.Now()
	svc.nowFn = func() time.Time { return now }

	if ok, _ := svc.IsConfigured(ctx); ok {
		t.Fatalf("expected unconfigured initially")
	}

	tok, err := svc.SetupPassword(ctx, "secret123")
	if err != nil || tok == "" {
		t.Fatalf("SetupPassword failed: %v", err)
	}
	if !svc.ValidateSession(tok) {
		t.Fatalf("expected newly created session valid")
	}

	// Setup twice must fail
	if _, err := svc.SetupPassword(ctx, "another123"); !errors.Is(err, ErrAlreadyConfigured) {
		t.Fatalf("expected ErrAlreadyConfigured, got %v", err)
	}

	// 5 wrong attempts trigger rate limit
	for i := 0; i < 5; i++ {
		_, err := svc.Login(ctx, "wrong-pass", "10.0.0.5")
		if !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("attempt %d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}

	var rlErr *RateLimitError
	if _, err := svc.Login(ctx, "secret123", "10.0.0.5"); !errors.As(err, &rlErr) {
		t.Fatalf("expected RateLimitError on 6th attempt, got %v", err)
	}

	// Advance past lockout window
	now = now.Add(65 * time.Second)
	tok2, err := svc.Login(ctx, "secret123", "10.0.0.5")
	if err != nil || tok2 == "" {
		t.Fatalf("login after lockout failed: %v", err)
	}

	// Change password invalidates old sessions
	tok3, err := svc.ChangePassword(ctx, "secret123", "newsecret456")
	if err != nil || tok3 == "" {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if svc.ValidateSession(tok2) {
		t.Fatalf("expected prior session invalidated after password change")
	}
	if !svc.ValidateSession(tok3) {
		t.Fatalf("expected new session valid")
	}
}
