package config

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config holds runtime configuration parsed from flags and environment variables.
type Config struct {
	ListenAddr        string
	DataDir           string
	InitPassword      string
	TrustedProxies    string
	LogLevel          string
	LogJSON           bool
	DevMode           bool
	AutoInstallXray       bool
	AutoInstallAether     bool
	AutoInstallPsiphon    bool
	AutoInstallFirefoxVPN bool
	AutoInstallWinDivert  bool
	AutoStartCore         bool
	MirrorURL         string
	WaitPID           int
}

// Load reads configuration from CLI flags and environment variables with sane defaults.
func Load() Config {
	cfg := Config{
		ListenAddr:        envOrDefault("C2RAY_LISTEN", ":2017"),
		DataDir:           envOrDefault("C2RAY_DATA_DIR", "./data"),
		InitPassword:      os.Getenv("C2RAY_PASSWORD"),
		TrustedProxies:    strings.TrimSpace(envOrDefault("C2RAY_TRUSTED_PROXIES", "")),
		LogLevel:          envOrDefault("C2RAY_LOG_LEVEL", "info"),
		LogJSON:           envBool("C2RAY_LOG_JSON", false),
		DevMode:           envBool("C2RAY_DEV", false),
		AutoInstallXray:       envBool("C2RAY_AUTO_INSTALL_XRAY", false),
		AutoInstallAether:     envBool("C2RAY_AUTO_INSTALL_AETHER", false),
		AutoInstallPsiphon:    envBool("C2RAY_AUTO_INSTALL_PSIPHON", false),
		AutoInstallFirefoxVPN: envBool("C2RAY_AUTO_INSTALL_FIREFOXVPN", false),
		AutoInstallWinDivert:  envBool("C2RAY_AUTO_INSTALL_WINDIVERT", false),
		AutoStartCore:         envBool("C2RAY_AUTO_START", true),
		MirrorURL:         strings.TrimSpace(os.Getenv("C2RAY_MIRROR_URL")),
	}

	fs := flag.NewFlagSet("c2ray", flag.ContinueOnError)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "HTTP listen address (env C2RAY_LISTEN)")
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "Persistent data directory (env C2RAY_DATA_DIR)")
	fs.StringVar(&cfg.TrustedProxies, "trusted-proxies", cfg.TrustedProxies, "Comma-separated trusted reverse proxy CIDRs/IPs (env C2RAY_TRUSTED_PROXIES)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level: debug, info, warn, error (env C2RAY_LOG_LEVEL)")
	fs.BoolVar(&cfg.LogJSON, "log-json", cfg.LogJSON, "Emit structured JSON logs (env C2RAY_LOG_JSON)")
	fs.BoolVar(&cfg.DevMode, "dev", cfg.DevMode, "Enable dev mode with permissive CORS (env C2RAY_DEV)")
	fs.BoolVar(&cfg.AutoInstallXray, "auto-install-xray", cfg.AutoInstallXray, "Auto-download Xray and Geo files on first boot if missing")
	fs.BoolVar(&cfg.AutoInstallAether, "auto-install-aether", cfg.AutoInstallAether, "Auto-download Aether on first boot if missing")
	fs.BoolVar(&cfg.AutoInstallPsiphon, "auto-install-psiphon", cfg.AutoInstallPsiphon, "Auto-download Psiphon on first boot if missing")
	fs.BoolVar(&cfg.AutoInstallFirefoxVPN, "auto-install-firefoxvpn", cfg.AutoInstallFirefoxVPN, "Auto-download Firefox VPN core on first boot if missing")
	fs.BoolVar(&cfg.AutoInstallWinDivert, "auto-install-windivert", cfg.AutoInstallWinDivert, "Auto-download WinDivert on first boot if missing (Windows)")
	fs.BoolVar(&cfg.AutoStartCore, "auto-start", cfg.AutoStartCore, "Auto-start core on boot when an active profile exists")
	fs.IntVar(&cfg.WaitPID, "wait-pid", 0, "Internal: wait for prior PID to exit before binding ports")
	_ = fs.Parse(os.Args[1:])

	if abs, err := filepath.Abs(cfg.DataDir); err == nil {
		cfg.DataDir = abs
	}

	return cfg
}

// DBPath returns the SQLite database file path.
func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, "c2ray.db")
}

// BinDir returns the directory storing managed core binaries such as xray.
func (c Config) BinDir() string {
	return filepath.Join(c.DataDir, "bin")
}

// AssetsDir returns the directory storing geoip.dat and geosite.dat.
func (c Config) AssetsDir() string {
	return filepath.Join(c.DataDir, "assets")
}

// LogsDir returns the directory storing runtime logs.
func (c Config) LogsDir() string {
	return filepath.Join(c.DataDir, "logs")
}

// TmpDir returns the directory used for temporary downloads and config checks.
func (c Config) TmpDir() string {
	return filepath.Join(c.DataDir, "tmp")
}

// AetherDir returns the persistent directory storing Aether WARP identity TOML files.
func (c Config) AetherDir() string {
	return filepath.Join(c.DataDir, "aether")
}

// HysteriaDir returns the persistent directory storing Hysteria certificates and state.
func (c Config) HysteriaDir() string {
	return filepath.Join(c.DataDir, "hysteria")
}

// DNSTunnelDir returns the persistent directory storing DNS tunnel configs, caches, and resolver datasets.
func (c Config) DNSTunnelDir() string {
	return filepath.Join(c.DataDir, "dnstunnel")
}

// PsiphonDir returns the persistent directory storing Psiphon state, server DB, and generated configs.
func (c Config) PsiphonDir() string {
	return filepath.Join(c.DataDir, "psiphon")
}

// FirefoxVPNDir returns the persistent directory storing Firefox VPN accounts, config.json, server cache, and logs.
func (c Config) FirefoxVPNDir() string {
	return filepath.Join(c.DataDir, "firefoxvpn")
}

// SNISpoofDir returns the persistent directory storing SNI-spoof proxy config and profiles.
func (c Config) SNISpoofDir() string {
	return filepath.Join(c.DataDir, "snispoof")
}

// EnsureDirs creates the data directory and all required subdirectories.
func (c Config) EnsureDirs() error {
	dirs := []string{
		c.DataDir,
		c.BinDir(),
		c.AssetsDir(),
		c.LogsDir(),
		c.TmpDir(),
		c.AetherDir(),
		c.HysteriaDir(),
		c.DNSTunnelDir(),
		c.PsiphonDir(),
		c.FirefoxVPNDir(),
		c.SNISpoofDir(),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}
