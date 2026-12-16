package controller

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

func TestEventHubRingAndSubscribe(t *testing.T) {
	hub := NewEventHub(3, slog.LevelInfo, nil)
	ch := hub.Subscribe()
	defer hub.Unsubscribe(ch)

	logger := hub.Logger()
	logger.Debug("ignored debug")
	logger.Info("msg1", slog.Int("n", 1))
	logger.Info("msg2", slog.Int("n", 2))
	logger.Warn("msg3")
	logger.Error("msg4")

	logs := hub.RecentLogs()
	if len(logs) != 3 {
		t.Fatalf("expected ring size 3, got %d", len(logs))
	}
	if logs[0].Message != "msg2" || logs[2].Message != "msg4" {
		t.Fatalf("unexpected ring order: %+v", logs)
	}

	got := 0
	timeout := time.After(time.Second)
	for got < 4 {
		select {
		case ev := <-ch:
			if ev.Type == "log" {
				got++
			}
		case <-timeout:
			t.Fatalf("timed out waiting for SSE log events, got %d", got)
		}
	}
}

func TestControllerConfigAndProfiles(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	hub := NewEventHub(50, slog.LevelInfo, nil)

	ctrl, err := New(cfgPath, hub)
	if err != nil {
		t.Fatalf("New controller failed: %v", err)
	}

	cfg := ctrl.GetConfig()
	cfg.Target = "104.17.148.22:443"
	cfg.Fallback = "104.17.148.22:443"
	cfg.Spoof.DropMode = "rotate"
	cfg.Spoof.D222SplitMode = "sni"
	cfg.Spoof.SNIPool = []string{"www.speedtest.net", "speedtest.net"}

	if err := ctrl.SaveConfig(cfg, false); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	// Reload in a fresh controller to verify persistence
	ctrl2, err := New(cfgPath, hub)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if ctrl2.GetConfig().Target != "104.17.148.22:443" || len(ctrl2.GetConfig().Spoof.SNIPool) != 2 {
		t.Fatalf("persisted config mismatch: %+v", ctrl2.GetConfig())
	}

	// Profiles CRUD
	if err := ctrl2.SaveProfile("ایرانسل-01", cfg); err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}
	if err := ctrl2.SaveProfile("../evil", cfg); err == nil {
		t.Fatalf("expected path traversal profile name to fail")
	}
	list, err := ctrl2.ListProfiles()
	if err != nil || len(list) != 1 || list[0] != "ایرانسل-01" {
		t.Fatalf("ListProfiles unexpected: %v (err=%v)", list, err)
	}
	loaded, err := ctrl2.LoadProfile("ایرانسل-01", false)
	if err != nil || loaded.Target != "104.17.148.22:443" {
		t.Fatalf("LoadProfile failed: %v", err)
	}
	if err := ctrl2.DeleteProfile("ایرانسل-01"); err != nil {
		t.Fatalf("DeleteProfile failed: %v", err)
	}
}
