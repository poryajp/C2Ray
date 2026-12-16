package config

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() failed: %v", err)
	}
	if cfg.Spoof.DropMode != "auto" || cfg.Spoof.PayloadMode != "clienthello" {
		t.Fatalf("unexpected spoof defaults: %+v", cfg.Spoof)
	}
	for _, m := range []string{
		"rotate", "rotate-ttl",
		"auto-hybrid", "ipopt-rr+frag", "ttl+frag", "badsum+frag",
		"ttl:8+rto", "ttl:8+rto+hex", "ipopt-rr39@50ms", "ipopt-ts36+rto", "ipopt-nop40", "md5sig+rto",
		"ttl:10+d222+rto", "ttl:9+d222@140ms", "ipopt-nop+d222+rto", "ttl:9+d222+rto+hex", "md5sig+d222@0ms",
	} {
		c := Default()
		c.Spoof.DropMode = m
		if err := c.Validate(); err != nil {
			t.Fatalf("expected drop_mode=%q to be valid, got: %v", m, err)
		}
	}

	// Verify Priority 5 fields: rotate_pool, settle range, d222_split_mode, payload_pool + http
	c5 := Default()
	c5.Spoof.DropMode = "rotate"
	c5.Spoof.RotatePool = DefaultRotatePool()
	c5.Spoof.SettleMinMs = 10
	c5.Spoof.SettleMaxMs = 50
	c5.Spoof.D222SplitMode = "sni"
	c5.Spoof.PayloadMode = "http"
	c5.Spoof.PayloadPool = []string{"clienthello", "hex", "http"}
	if err := c5.Validate(); err != nil {
		t.Fatalf("expected Priority 5 rotate config to be valid, got: %v", err)
	}
}

func TestLoadFile_UTF8BOMAndNormalization(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	jsonBody := "\xef\xbb\xbf" + `{
		"listen": "127.0.0.1:41443",
		"destinations": {
			"Target.Example": "104.18.137.67",
			"alt.example": "104.17.147.22:8443"
		},
		"fallback": "104.17.147.22",
		"dns": {"enabled": false, "timeout_ms": 1500},
		"spoof": {
			"drop_mode": "ipopt-ra",
			"ttl": 9,
			"payload_mode": "hex",
			"sni_pool": ["chess.com", "www.speedtest.net"],
			"inject_delay_min_ms": 1,
			"inject_delay_max_ms": 3
		},
		"log": {"level": "DEBUG", "json": true}
	}`
	if err := os.WriteFile(cfgPath, []byte(jsonBody), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if cfg.Destinations["target.example"] != "104.18.137.67:443" {
		t.Fatalf("got %q", cfg.Destinations["target.example"])
	}
	if cfg.Fallback != "104.17.147.22:443" {
		t.Fatalf("Fallback = %q", cfg.Fallback)
	}
	if cfg.Spoof.DropMode != "ipopt-ra" || cfg.Spoof.PayloadMode != "hex" {
		t.Fatalf("unexpected spoof: %+v", cfg.Spoof)
	}
	wantPorts := []uint16{443, 8443}
	if got := cfg.TargetPorts(); !reflect.DeepEqual(got, wantPorts) {
		t.Fatalf("TargetPorts = %v, want %v", got, wantPorts)
	}
}

func TestLoadFromArgs_CLIOverridesPreserveUnsetJSON(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	jsonBody := `{
		"dns": {"enabled": false, "timeout_ms": 2000},
		"spoof": {"drop_mode": "ipopt-ts", "ttl": 7, "payload_mode": "hex"}
	}`
	if err := os.WriteFile(cfgPath, []byte(jsonBody), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFromArgs([]string{"--config", cfgPath, "--listen", "127.0.0.1:42443", "--verbose"}, io.Discard)
	if err != nil {
		t.Fatalf("LoadFromArgs failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:42443" {
		t.Fatalf("Listen = %q", cfg.Listen)
	}
	if cfg.DNS.Enabled {
		t.Fatal("unset --dns-enabled clobbered JSON dns.enabled=false")
	}
	if cfg.Spoof.DropMode != "ipopt-ts" || cfg.Spoof.PayloadMode != "hex" || cfg.Spoof.TTL != 7 {
		t.Fatalf("unset CLI flags clobbered JSON spoof settings: %+v", cfg.Spoof)
	}
	if !cfg.Verbose || cfg.Log.Level != "debug" {
		t.Fatalf("expected --verbose to set debug level")
	}

	cfg2, err := LoadFromArgs([]string{"--config", cfgPath, "--drop-mode", "ttl", "--ttl", "9", "--sni-decoy", "www.speedtest.net,chess.com"}, io.Discard)
	if err != nil {
		t.Fatalf("LoadFromArgs override failed: %v", err)
	}
	if cfg2.Spoof.DropMode != "ttl" || cfg2.Spoof.TTL != 9 || len(cfg2.Spoof.SNIPool) != 2 {
		t.Fatalf("CLI override failed: %+v", cfg2.Spoof)
	}
}

func TestLoadFile_MinimalTargetConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "minimal.json")
	jsonBody := `{
		"listen": "127.0.0.1:40443",
		"target": "104.17.148.22:443",
		"spoof": {
			"drop_mode": "rotate",
			"d222_split_mode": "sni",
			"settle_min_ms": 10,
			"settle_max_ms": 50,
			"payload_pool": ["clienthello", "hex", "http"],
			"sni_pool": ["www.speedtest.net"]
		},
		"log": {
			"level": "info"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(jsonBody), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile minimal failed: %v", err)
	}
	if cfg.Target != "104.17.148.22:443" || cfg.Fallback != "104.17.148.22:443" {
		t.Fatalf("expected target/fallback=104.17.148.22:443, got target=%q fallback=%q", cfg.Target, cfg.Fallback)
	}
	if cfg.DNS.Enabled {
		t.Fatalf("expected dns.enabled=false by default for minimal config")
	}
	if len(cfg.Destinations) != 0 {
		t.Fatalf("expected empty destinations map, got %v", cfg.Destinations)
	}
	if cfg.Spoof.DropMode != "rotate" || cfg.Spoof.D222SplitMode != "sni" {
		t.Fatalf("unexpected spoof config: %+v", cfg.Spoof)
	}
}

func TestValidate_InvalidConfigs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad_drop_mode", func(c *Config) { c.Spoof.DropMode = "magic" }},
		{"bad_drop_delay", func(c *Config) { c.Spoof.DropMode = "ttl:8@5000ms" }},
		{"bad_ttl_prefix", func(c *Config) { c.Spoof.DropMode = "ttl:99+rto" }},
		{"bad_payload_mode", func(c *Config) { c.Spoof.PayloadMode = "ftp" }},
		{"bad_d222_split_mode", func(c *Config) { c.Spoof.D222SplitMode = "magic" }},
		{"bad_settle_range", func(c *Config) { c.Spoof.SettleMinMs = 80; c.Spoof.SettleMaxMs = 20 }},
		{"bad_rotate_pool", func(c *Config) { c.Spoof.RotatePool = []string{"md5sig+d222", "nope"} }},
		{"bad_hex", func(c *Config) { c.Spoof.HexPayload = "zz11" }},
		{"bad_ttl", func(c *Config) { c.Spoof.TTL = 0 }},
		{"empty_sni_pool", func(c *Config) { c.Spoof.SNIPool = nil }},
		{"bad_delay", func(c *Config) { c.Spoof.InjectDelayMinMs = 10; c.Spoof.InjectDelayMaxMs = 2 }},
		{"pad_too_large", func(c *Config) { c.Spoof.MaxExtraPad = 1500 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
