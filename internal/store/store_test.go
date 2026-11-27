package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"c2ray/internal/model"
)

func TestStoreMigrateAndSettingsDefaults(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "c2ray.db")

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// Run Migrate twice to verify idempotency.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate failed: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}

	repo := NewSettingsRepo(st)
	if err := repo.SeedDefaults(ctx); err != nil {
		t.Fatalf("first SeedDefaults failed: %v", err)
	}
	if err := repo.SeedDefaults(ctx); err != nil {
		t.Fatalf("second SeedDefaults failed: %v", err)
	}

	got, err := repo.GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll failed: %v", err)
	}

	if got.Inbounds.SocksPort != 1088 {
		t.Fatalf("expected SocksPort=1088, got %d", got.Inbounds.SocksPort)
	}
	if !got.Inbounds.SocksUDP {
		t.Fatalf("expected SocksUDP=true, got false")
	}
	if got.Inbounds.SocksAuth {
		t.Fatalf("expected SocksAuth=false, got true")
	}
	if got.Inbounds.HTTPPort != 1089 {
		t.Fatalf("expected HTTPPort=1089, got %d", got.Inbounds.HTTPPort)
	}
	if got.Geo.Source != "chocolate4u/Iran-v2ray-rules" {
		t.Fatalf("expected Geo.Source=chocolate4u/Iran-v2ray-rules, got %q", got.Geo.Source)
	}

	// Update inbounds and confirm round-trip persistence.
	updatedInbounds := got.Inbounds
	updatedInbounds.SocksPort = 2088
	updatedInbounds.SocksAuth = true
	raw, err := json.Marshal(updatedInbounds)
	if err != nil {
		t.Fatalf("marshal updated inbounds: %v", err)
	}
	if err := repo.SetRaw(ctx, "inbounds", raw); err != nil {
		t.Fatalf("SetRaw failed: %v", err)
	}

	after, err := repo.GetAll(ctx)
	if err != nil {
		t.Fatalf("GetAll after SetRaw failed: %v", err)
	}
	if after.Inbounds.SocksPort != 2088 || !after.Inbounds.SocksAuth {
		t.Fatalf("updated inbounds mismatch: %+v", after.Inbounds)
	}
}

func TestSubscriptionSyncPreservesTestResultsAndActiveState(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "c2ray.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	subRepo := NewSubscriptionRepo(st)
	profRepo := NewProfileRepo(st)

	sub, err := subRepo.Create(ctx, model.Subscription{Name: "Feed A", URL: "https://example.com/sub"})
	if err != nil {
		t.Fatalf("Create subscription: %v", err)
	}

	p1 := model.Profile{
		Remark: "DE-1", Protocol: "vless", Address: "de1.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	}
	p2 := model.Profile{
		Remark: "US-1", Protocol: "vless", Address: "us1.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	}

	added, updated, removed, err := profRepo.SyncSubscriptionProfiles(ctx, sub.ID, []model.Profile{p1, p2})
	if err != nil || added != 2 || updated != 0 || removed != 0 {
		t.Fatalf("initial sync unexpected: added=%d updated=%d removed=%d err=%v", added, updated, removed, err)
	}

	list, err := profRepo.List(ctx, ProfileFilter{SubscriptionID: &sub.ID})
	if err != nil || len(list) != 2 {
		t.Fatalf("list after sync: len=%d err=%v", len(list), err)
	}

	// Mark DE-1 active and insert a test result row for DE-1
	if _, err := profRepo.SetActive(ctx, list[0].ID); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `INSERT INTO test_results (profile_id, delay_ms) VALUES (?, 88)`, list[0].ID); err != nil {
		t.Fatalf("insert test_result: %v", err)
	}

	// Second sync: DE-1 renamed slightly, US-1 removed, FR-1 added.
	p1Renamed := p1
	p1Renamed.Remark = "DE-1 (Fast)"
	p3 := model.Profile{
		Remark: "FR-1", Protocol: "vless", Address: "fr1.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "33333333-3333-3333-3333-333333333333"},
	}

	added, updated, removed, err = profRepo.SyncSubscriptionProfiles(ctx, sub.ID, []model.Profile{p1Renamed, p3})
	if err != nil || added != 1 || updated != 1 || removed != 1 {
		t.Fatalf("resync unexpected: added=%d updated=%d removed=%d err=%v", added, updated, removed, err)
	}

	after, err := profRepo.List(ctx, ProfileFilter{SubscriptionID: &sub.ID})
	if err != nil || len(after) != 2 {
		t.Fatalf("list after resync: len=%d err=%v", len(after), err)
	}
	if !after[0].IsActive || after[0].TestResult == nil || *after[0].TestResult.DelayMS != 88 {
		t.Fatalf("expected active state and test result preserved on %+v", after[0])
	}
}
