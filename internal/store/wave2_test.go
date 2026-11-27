package store

import (
	"context"
	"path/filepath"
	"testing"

	"c2ray/internal/model"
)

func TestWave2ReposTestResultsRoutingAndBalancers(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "wave2.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	profRepo := NewProfileRepo(st)
	testRepo := NewTestResultRepo(st)
	routeRepo := NewRoutingRepo(st)
	balRepo := NewBalancerRepo(st)

	p1, err := profRepo.Create(ctx, model.Profile{
		Remark: "Node-OK", Protocol: "vless", Address: "ok.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	})
	if err != nil {
		t.Fatalf("Create p1: %v", err)
	}
	p2, err := profRepo.Create(ctx, model.Profile{
		Remark: "Node-Timeout", Protocol: "vless", Address: "bad.example.com", Port: 443,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	})
	if err != nil {
		t.Fatalf("Create p2: %v", err)
	}

	// Partial test result updates must preserve prior metrics
	tcpVal := 42
	if err := testRepo.Upsert(ctx, model.TestResult{ProfileID: p1.ID, TCPingMS: &tcpVal}); err != nil {
		t.Fatalf("Upsert tcping: %v", err)
	}
	delayVal := 125
	if err := testRepo.Upsert(ctx, model.TestResult{ProfileID: p1.ID, DelayMS: &delayVal}); err != nil {
		t.Fatalf("Upsert delay: %v", err)
	}
	speedVal := 48.5
	if err := testRepo.Upsert(ctx, model.TestResult{ProfileID: p1.ID, SpeedMbps: &speedVal}); err != nil {
		t.Fatalf("Upsert speed: %v", err)
	}
	gotP1, err := profRepo.Get(ctx, p1.ID)
	if err != nil || gotP1.TestResult == nil || *gotP1.TestResult.TCPingMS != 42 || *gotP1.TestResult.DelayMS != 125 || *gotP1.TestResult.SpeedMbps != 48.5 {
		t.Fatalf("expected preserved tcping, delay & speed, got %+v", gotP1.TestResult)
	}

	// ClearMode must clear only the selected metric while preserving the other columns
	if err := testRepo.ClearMode(ctx, "delay", []int64{p1.ID}); err != nil {
		t.Fatalf("ClearMode delay: %v", err)
	}
	gotP1, err = profRepo.Get(ctx, p1.ID)
	if err != nil || gotP1.TestResult == nil || gotP1.TestResult.DelayMS != nil ||
		gotP1.TestResult.TCPingMS == nil || *gotP1.TestResult.TCPingMS != 42 ||
		gotP1.TestResult.SpeedMbps == nil || *gotP1.TestResult.SpeedMbps != 48.5 {
		t.Fatalf("ClearMode(delay) should clear only delay_ms, got %+v", gotP1.TestResult)
	}
	// Re-insert delay so downstream timeout pruning assertions stay intact
	if err := testRepo.Upsert(ctx, model.TestResult{ProfileID: p1.ID, DelayMS: &delayVal}); err != nil {
		t.Fatalf("re-upsert delay: %v", err)
	}

	// Timeout deletion removes p2 but keeps p1
	if err := testRepo.Upsert(ctx, model.TestResult{ProfileID: p2.ID, Error: "i/o timeout"}); err != nil {
		t.Fatalf("Upsert error: %v", err)
	}
	deleted, err := testRepo.DeleteTimeoutProfiles(ctx, nil, false)
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 deleted timeout profile, got %d (err=%v)", deleted, err)
	}

	// Routing presets & reorder
	rules, err := routeRepo.ApplyPreset(ctx, "bypass-iran")
	if err != nil || len(rules) != 4 {
		t.Fatalf("bypass-iran preset expected 4 rules, got %d (err=%v)", len(rules), err)
	}
	if err := routeRepo.Reorder(ctx, []int64{rules[3].ID, rules[2].ID, rules[1].ID, rules[0].ID}); err != nil {
		t.Fatalf("Reorder: %v", err)
	}
	reordered, err := routeRepo.List(ctx)
	if err != nil || reordered[0].ID != rules[3].ID {
		t.Fatalf("unexpected reorder output: %+v", reordered)
	}

	// Balancer CRUD
	bg, err := balRepo.Create(ctx, model.BalancerGroup{
		Name:              "AutoBest",
		Strategy:          "leastPing",
		FallbackProfileID: &p1.ID,
		MemberIDs:         []int64{p1.ID},
	})
	if err != nil || len(bg.MemberIDs) != 1 || bg.Strategy != "leastPing" {
		t.Fatalf("Create balancer failed: %+v err=%v", bg, err)
	}
	if err := balRepo.Delete(ctx, bg.ID); err != nil {
		t.Fatalf("Delete balancer: %v", err)
	}
}
