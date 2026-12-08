package tester

import (
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/store"
)

func TestTCPingBatchAndCancel(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	profRepo := store.NewProfileRepo(st)
	testRepo := store.NewTestResultRepo(st)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port

	// Grab a closed port for error testing
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	pOK, _ := profRepo.Create(ctx, model.Profile{
		Remark: "LocalOK", Protocol: "vless", Address: "127.0.0.1", Port: tcpPort,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	})
	pDead, _ := profRepo.Create(ctx, model.Profile{
		Remark: "LocalDead", Protocol: "vless", Address: "127.0.0.1", Port: closedPort,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	})

	var mu sync.Mutex
	var events []ProgressEvent
	doneCh := make(chan struct{})

	runner := NewRunner(testRepo, nil, "", t.TempDir(), func(ev ProgressEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		if ev.Done {
			close(doneCh)
		}
	})

	settings := model.DefaultSettings()
	settings.Test.TimeoutSec = 1
	if _, err := runner.StartJob(ModeTCPing, []model.Profile{pOK, pDead}, settings); err != nil {
		t.Fatalf("StartJob failed: %v", err)
	}

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for tcping job")
	}

	gotOK, _ := profRepo.Get(ctx, pOK.ID)
	gotDead, _ := profRepo.Get(ctx, pDead.ID)
	if gotOK.TestResult == nil || gotOK.TestResult.TCPingMS == nil || *gotOK.TestResult.TCPingMS <= 0 {
		t.Fatalf("expected valid tcping on pOK, got %+v", gotOK.TestResult)
	}
	if gotDead.TestResult == nil || gotDead.TestResult.TCPingMS == nil || *gotDead.TestResult.TCPingMS != -1 || gotDead.TestResult.TCPingError == "" {
		t.Fatalf("expected tcping_ms=-1 and tcping_error on closed port pDead, got %+v", gotDead.TestResult)
	}
	if gotDead.TestResult.DelayMS != nil || gotDead.TestResult.DelayError != "" {
		t.Fatalf("tcping failure must not pollute delay fields, got %+v", gotDead.TestResult)
	}
	mu.Lock()
	evCount := len(events)
	mu.Unlock()
	if evCount < 3 {
		t.Fatalf("expected 2 progress + 1 done events, got %d", evCount)
	}
}

func TestParseXrayStartupFailure(t *testing.T) {
	sample := `Xray 26.x
2026/11/27 01:09:09 [Info] infra/conf/serial: Reading config: batch-test.json
Failed to start: main: failed to load config files: [batch-test.json] > infra/conf: failed to build outbound config with tag out-21 > infra/conf: vless without TLS or other encryption is prohibited unless the server address is a private IP or domain
`
	idx, msg := parseXrayStartupFailure(sample)
	if idx != 21 {
		t.Fatalf("expected badIdx=21, got %d", idx)
	}
	if msg != "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain" {
		t.Fatalf("unexpected extracted reason: %q", msg)
	}

	idx2, msg2 := parseXrayStartupFailure("Failed to start: main: generic bind error")
	if idx2 != -1 || msg2 == "" {
		t.Fatalf("expected idx=-1 and non-empty msg, got idx=%d msg=%q", idx2, msg2)
	}
}

func TestConcurrentSingleTests(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	profRepo := store.NewProfileRepo(st)
	testRepo := store.NewTestResultRepo(st)

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen1: %v", err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()

	for _, ln := range []net.Listener{ln1, ln2} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}(ln)
	}

	p1, _ := profRepo.Create(ctx, model.Profile{
		Remark: "Single1", Protocol: "vless", Address: "127.0.0.1", Port: ln1.Addr().(*net.TCPAddr).Port,
		Settings: model.ProfileSettings{UUID: "11111111-1111-1111-1111-111111111111"},
	})
	p2, _ := profRepo.Create(ctx, model.Profile{
		Remark: "Single2", Protocol: "vless", Address: "127.0.0.1", Port: ln2.Addr().(*net.TCPAddr).Port,
		Settings: model.ProfileSettings{UUID: "22222222-2222-2222-2222-222222222222"},
	})

	var mu sync.Mutex
	var events []ProgressEvent
	doneCount := 0
	allDone := make(chan struct{})

	runner := NewRunner(testRepo, nil, "", t.TempDir(), func(ev ProgressEvent) {
		mu.Lock()
		events = append(events, ev)
		if ev.Done && ev.Single {
			doneCount++
			if doneCount == 2 {
				close(allDone)
			}
		}
		mu.Unlock()
	})

	settings := model.DefaultSettings()
	settings.Test.TimeoutSec = 1

	id1, err := runner.StartSingleTest(ModeTCPing, p1, settings)
	if err != nil {
		t.Fatalf("StartSingleTest 1 failed: %v", err)
	}
	id2, err := runner.StartSingleTest(ModeTCPing, p2, settings)
	if err != nil {
		t.Fatalf("StartSingleTest 2 failed: %v", err)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct single job IDs, got %q", id1)
	}

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for concurrent single tests")
	}

	if runner.Status().Running {
		t.Fatalf("single tests must not mark batch Status().Running true")
	}

	got1, _ := profRepo.Get(ctx, p1.ID)
	got2, _ := profRepo.Get(ctx, p2.ID)
	if got1.TestResult == nil || got1.TestResult.TCPingMS == nil || *got1.TestResult.TCPingMS <= 0 {
		t.Fatalf("expected valid tcping on p1, got %+v", got1.TestResult)
	}
	if got2.TestResult == nil || got2.TestResult.TCPingMS == nil || *got2.TestResult.TCPingMS <= 0 {
		t.Fatalf("expected valid tcping on p2, got %+v", got2.TestResult)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, ev := range events {
		if !ev.Single {
			t.Fatalf("expected Single=true on all events, got %+v", ev)
		}
	}
}
