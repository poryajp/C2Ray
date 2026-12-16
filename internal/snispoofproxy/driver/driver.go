package driver

import (
	"context"
	"net/http"
)

// Capabilities describes OS support, privilege status, and driver/firewall readiness for SNI-spoof.
type Capabilities struct {
	Supported        bool     `json:"supported"`
	OS               string   `json:"os"`
	Arch             string   `json:"arch"`
	Backend          string   `json:"backend"` // "windivert" | "nfqueue-nftables" | "nfqueue-iptables" | "unsupported"
	AdminPrivileges  bool     `json:"admin_privileges"`
	NetRaw           bool     `json:"net_raw"`
	DriverReady      bool     `json:"driver_ready"`
	FirewallReady    bool     `json:"firewall_ready"`
	CanInstallDriver bool     `json:"can_install_driver"`
	CanElevate       bool     `json:"can_elevate"`
	DriverDir        string   `json:"driver_dir,omitempty"`
	DriverVersion    string   `json:"driver_version,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	Hints            []string `json:"hints,omitempty"`
}

// InstallOptions controls driver/prerequisite installation or probing.
type InstallOptions struct {
	BinDir     string
	TmpDir     string
	MirrorURL  string
	Client     *http.Client
	OnProgress func(stage string, downloaded, total int64)
}

// Detect inspects OS capabilities, privileges, and driver/kernel readiness.
func Detect(binDir string) Capabilities {
	return detectPlatform(binDir)
}

// Install downloads and installs the WinDivert driver on Windows, or attempts to load
// required kernel modules and verify NFQUEUE on Linux.
func Install(ctx context.Context, opts InstallOptions) (string, error) {
	return installPlatform(ctx, opts)
}

// ResolveDriverDir returns the directory containing the platform driver files if present.
func ResolveDriverDir(binDir string) (string, bool) {
	return resolveDriverDirPlatform(binDir)
}
