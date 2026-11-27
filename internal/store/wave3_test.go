package store

import (
	"context"
	"path/filepath"
	"testing"

	"c2ray/internal/model"
)

func TestWave3TokensCloneMoveAndBackupRestore(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "wave3.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := NewSettingsRepo(st).SeedDefaults(ctx); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}

	// 1. API tokens
	tokRepo := NewTokenRepo(st)
	rawTok, meta, err := tokRepo.Create(ctx, "CI Automation")
	if err != nil || meta.Name != "CI Automation" || len(rawTok) < 20 {
		t.Fatalf("Create token failed: %v", err)
	}
	ok, err := tokRepo.Validate(ctx, rawTok)
	if err != nil || !ok {
		t.Fatalf("Validate token failed: ok=%v err=%v", ok, err)
	}
	badOK, _ := tokRepo.Validate(ctx, "c2r_invalid")
	if badOK {
		t.Fatalf("expected invalid token rejected")
	}

	// 2. Profile clone, move, reorder
	subRepo := NewSubscriptionRepo(st)
	profRepo := NewProfileRepo(st)
	sub, _ := subRepo.Create(ctx, model.Subscription{Name: "Group1"})
	p1, _ := profRepo.Create(ctx, model.Profile{
		Remark: "Primary", Protocol: "vless", Address: "a.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	})
	cloned, err := profRepo.Clone(ctx, p1.ID)
	if err != nil || cloned.Remark != "Primary (Copy)" {
		t.Fatalf("Clone failed: %+v err=%v", cloned, err)
	}
	moved, err := profRepo.MoveGroup(ctx, []int64{cloned.ID}, &sub.ID)
	if err != nil || moved != 1 {
		t.Fatalf("MoveGroup failed: moved=%d err=%v", moved, err)
	}
	if err := profRepo.Reorder(ctx, []int64{cloned.ID, p1.ID}); err != nil {
		t.Fatalf("Reorder failed: %v", err)
	}

	// 3. Backup export -> wipe -> restore
	bundle, err := ExportBackup(ctx, st)
	if err != nil || len(bundle.Profiles) != 2 || len(bundle.Subscriptions) != 1 {
		t.Fatalf("ExportBackup unexpected: %+v err=%v", bundle, err)
	}
	if _, err := profRepo.BulkDelete(ctx, []int64{p1.ID, cloned.ID}); err != nil {
		t.Fatalf("BulkDelete: %v", err)
	}

	sum, err := RestoreBackup(ctx, st, *bundle)
	if err != nil || sum.Profiles != 2 || sum.Subscriptions != 1 {
		t.Fatalf("RestoreBackup unexpected: %+v err=%v", sum, err)
	}
	// API token must survive backup restore!
	stillValid, _ := tokRepo.Validate(ctx, rawTok)
	if !stillValid {
		t.Fatalf("expected API token preserved across backup restore")
	}
}
