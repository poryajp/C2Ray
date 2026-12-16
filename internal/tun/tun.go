package tun

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"c2ray/internal/model"
)

const tunStateFilename = "tun-state.json"

// Capabilities describes whether the host/container supports TUN mode.
type Capabilities struct {
	Supported        bool   `json:"supported"`
	OS               string `json:"os"`
	TunDevice        bool   `json:"tun_device"`
	NetAdmin         bool   `json:"net_admin"`
	IPCommand        bool   `json:"ip_command"`
	AdminPrivileges  bool   `json:"admin_privileges"`
	DriverReady      bool   `json:"driver_ready"`
	ToolsReady       bool   `json:"tools_ready"`
	XrayVersionOK    bool   `json:"xray_version_ok"`
	CanInstallDriver bool   `json:"can_install_driver"`
	CanElevate       bool   `json:"can_elevate"`
	Reason           string `json:"reason,omitempty"`
}

// PreparedInfo captures pre-TUN host networking state and resolved OS interface naming.
type PreparedInfo struct {
	InterfaceName     string
	PhysicalGateway   string
	PhysicalInterface string
	PhysicalIfIndex   uint32
	NetworkService    string
}

// BypassInfo describes how out-of-band diagnostics (tests, Aether scans) bypass an active TUN.
type BypassInfo struct {
	Active            bool
	SOMark            int
	PhysicalInterface string
	PhysicalIfIndex   uint32
	PhysicalGateway   string
	SOCKSPort         int
	ResolveSOCKSPort  int
}

// EffectiveSOCKSPort returns the DNS-resolving physical-layer bypass SOCKS5 port when running,
// falling back to the raw Xray tun-bypass-in SOCKSPort.
func (b BypassInfo) EffectiveSOCKSPort() int {
	if b.ResolveSOCKSPort > 0 {
		return b.ResolveSOCKSPort
	}
	return b.SOCKSPort
}

// WintunInstallOptions controls how wintun.dll is downloaded and verified on Windows.
type WintunInstallOptions struct {
	BinDir     string
	TmpDir     string
	MirrorURL  string
	Client     *http.Client
	OnProgress func(stage string, downloaded, total int64)
}

// RoutePlan holds ordered `ip` subcommand argument lists for configuring policy routing.
type RoutePlan struct {
	Commands [][]string
}

type persistedRoute struct {
	CIDR    string `json:"cidr"`
	Gateway string `json:"gateway"`
	IfIndex uint32 `json:"if_index,omitempty"`
}

type persistedState struct {
	OS                string           `json:"os"`
	InterfaceName     string           `json:"interface_name"`
	BypassRoutes      []persistedRoute `json:"bypass_routes,omitempty"`
	MacNetworkService string           `json:"mac_network_service,omitempty"`
	MacPrevDNS        []string         `json:"mac_prev_dns,omitempty"`
	MacDNSChanged     bool             `json:"mac_dns_changed,omitempty"`
}

var (
	darwinUtunRe = regexp.MustCompile(`^utun[0-9]+$`)
	semverRe     = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?`)
)

// AetherBypassCIDRs returns Cloudflare WARP/MASQUE edge IPv4 CIDRs that must bypass TUN
// via the physical gateway on platforms without SO_MARK (Windows/macOS).
func AetherBypassCIDRs() []string {
	return []string{
		"162.159.192.0/24",
		"162.159.193.0/24",
		"162.159.195.0/24",
		"162.159.196.0/24",
		"162.159.197.0/24",
		"162.159.198.0/24",
		"162.159.199.0/24",
		"162.159.204.0/24",
		"188.114.96.0/24",
		"188.114.97.0/24",
		"188.114.98.0/24",
		"188.114.99.0/24",
	}
}

func isLikelyTUNInterface(name, tunName string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if tun := strings.ToLower(strings.TrimSpace(tunName)); tun != "" && n == tun {
		return true
	}
	return strings.Contains(n, "wintun") ||
		strings.Contains(n, "c2ray") ||
		strings.HasPrefix(n, "utun") ||
		strings.HasPrefix(n, "tun")
}

// NormalizeInterfaceName returns a valid TUN interface name for targetOS.
func NormalizeInterfaceName(goos, requested string) string {
	name := strings.TrimSpace(requested)
	if strings.EqualFold(strings.TrimSpace(goos), "darwin") {
		if darwinUtunRe.MatchString(name) {
			return name
		}
		return "utun10"
	}
	if name == "" {
		return "c2ray0"
	}
	return name
}

// IsXrayNativeTUNVersion reports whether the installed Xray version supports cross-platform
// native TUN auto-routing options (v26.10+ required on Windows/macOS).
func IsXrayNativeTUNVersion(goos, ver string) bool {
	if strings.EqualFold(strings.TrimSpace(goos), "linux") {
		return true
	}
	trimmed := strings.TrimSpace(ver)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, "custom") {
		return true
	}
	m := semverRe.FindStringSubmatch(trimmed)
	if len(m) < 3 {
		// Non-semver custom/dev version strings should not block local testing.
		return true
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 26 || (major == 26 && minor >= 10)
}

func normalizePublicCIDR(raw string) (cidr string, isV4 bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ip == nil || ipNet == nil {
			return "", false, false
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			return "", false, false
		}
		return ipNet.String(), ip.To4() != nil, true
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return "", false, false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", true, true
	}
	return ip.String() + "/128", false, true
}

func gatewayIPFromCIDR(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "172.19.0.1"
	}
	if strings.Contains(s, "/") {
		if ip, _, err := net.ParseCIDR(s); err == nil && ip != nil {
			return ip.String()
		}
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return "172.19.0.1"
}

// BuildRoutePlan computes the Linux iproute2 commands needed for TUN mode without routing loops.
func BuildRoutePlan(cfg model.TUNSettings, serverIPs []string) RoutePlan {
	iface := NormalizeInterfaceName("linux", cfg.InterfaceName)
	addr := cfg.Address
	if addr == "" {
		addr = "172.19.0.1/30"
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	mark := cfg.SOFMark
	if mark <= 0 {
		mark = 255
	}
	table := cfg.RouteTable
	if table <= 0 {
		table = 100
	}

	cmds := [][]string{
		{"addr", "replace", addr, "dev", iface},
		{"link", "set", "dev", iface, "mtu", fmt.Sprintf("%d", mtu), "up"},
	}

	if cfg.AutoRoute {
		// Marked packets from Xray outbounds bypass the TUN table and use main table directly.
		cmds = append(cmds,
			[]string{"rule", "add", "fwmark", fmt.Sprintf("%d/0xff", mark), "lookup", "main", "pref", "9000"},
		)
		// Bypass proxy server endpoints explicitly so connections to upstream servers never loop.
		seen := map[string]bool{}
		for _, ipStr := range serverIPs {
			cidr, _, ok := normalizePublicCIDR(ipStr)
			if !ok || seen[cidr] {
				continue
			}
			seen[cidr] = true
			cmds = append(cmds, []string{"rule", "add", "to", cidr, "lookup", "main", "pref", "9005"})
		}
		// Keep local LAN traffic on main table.
		for _, lan := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
			cmds = append(cmds, []string{"rule", "add", "to", lan, "lookup", "main", "pref", "9010"})
		}
		// Route remaining traffic into TUN interface table.
		cmds = append(cmds,
			[]string{"route", "replace", "default", "dev", iface, "table", fmt.Sprintf("%d", table)},
			[]string{"rule", "add", "lookup", fmt.Sprintf("%d", table), "pref", "9100"},
		)
	}

	return RoutePlan{Commands: cmds}
}

// Manager supervises TUN device bring-up, platform DNS/bypass helpers, and deterministic cleanup.
type Manager struct {
	mu              sync.Mutex
	active          bool
	routeTable      int
	soMark          int
	bypassPort      int
	bypassProxy     *bypassSOCKSProxy
	binDir          string
	tmpDir          string
	xrayVersionFn   func() string
	prepared        PreparedInfo
	lastPhysical    PreparedInfo
	lastState       *persistedState
	capsOverride    func() Capabilities
	setupOverride   func(context.Context, model.TUNSettings, []string) error
	cleanupOverride func() error
}

// NewManager creates a cross-platform TUN Manager.
func NewManager() *Manager {
	return &Manager{routeTable: 100}
}

// Configure sets runtime paths and Xray version lookup needed for Windows/macOS TUN management.
func (m *Manager) Configure(binDir, tmpDir string, xrayVersionFn func() string) {
	m.mu.Lock()
	m.binDir = binDir
	m.tmpDir = tmpDir
	m.xrayVersionFn = xrayVersionFn
	m.mu.Unlock()
}

func (m *Manager) currentXrayVersion() string {
	m.mu.Lock()
	fn := m.xrayVersionFn
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return ""
}

func (m *Manager) paths() (binDir, tmpDir string) {
	m.mu.Lock()
	binDir = m.binDir
	tmpDir = m.tmpDir
	m.mu.Unlock()
	return binDir, tmpDir
}

func (m *Manager) statePath() string {
	_, tmpDir := m.paths()
	if strings.TrimSpace(tmpDir) == "" {
		return ""
	}
	return filepath.Join(tmpDir, tunStateFilename)
}

func (m *Manager) saveState(st persistedState) error {
	m.mu.Lock()
	cp := st
	m.lastState = &cp
	m.mu.Unlock()

	p := m.statePath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

func (m *Manager) loadState() (*persistedState, error) {
	p := m.statePath()
	if p != "" {
		if data, err := os.ReadFile(p); err == nil {
			var st persistedState
			if err := json.Unmarshal(data, &st); err == nil {
				return &st, nil
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastState != nil {
		cp := *m.lastState
		return &cp, nil
	}
	return nil, nil
}

func (m *Manager) clearState() {
	m.mu.Lock()
	m.lastState = nil
	m.mu.Unlock()
	if p := m.statePath(); p != "" {
		_ = os.Remove(p)
	}
}

// SetTestHooks overrides platform TUN operations for deterministic unit testing.
func (m *Manager) SetTestHooks(
	caps func() Capabilities,
	setup func(context.Context, model.TUNSettings, []string) error,
	cleanup func() error,
) {
	m.mu.Lock()
	m.capsOverride = caps
	m.setupOverride = setup
	m.cleanupOverride = cleanup
	m.mu.Unlock()
}

// Active reports whether TUN routing rules or platform helpers are currently active.
func (m *Manager) Active() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// SetBypassPort records the loopback SOCKS5 port (tun-bypass-in) bound to main Xray's direct outbound.
func (m *Manager) SetBypassPort(port int) {
	m.mu.Lock()
	if port > 0 {
		m.bypassPort = port
	} else {
		m.bypassPort = 0
	}
	m.mu.Unlock()
}

// StartBypassProxy starts the DNS-safe physical-layer bypass SOCKS5 bridge (reusing any already-running instance).
func (m *Manager) StartBypassProxy(directDNS []string) (int, error) {
	m.mu.Lock()
	if m.bypassProxy != nil && m.bypassProxy.Port() > 0 {
		port := m.bypassProxy.Port()
		m.mu.Unlock()
		return port, nil
	}
	m.mu.Unlock()

	p, err := newBypassSOCKSProxy(m, directDNS)
	if err != nil {
		return 0, err
	}

	m.mu.Lock()
	if m.bypassProxy != nil && m.bypassProxy.Port() > 0 {
		port := m.bypassProxy.Port()
		m.mu.Unlock()
		_ = p.Close()
		return port, nil
	}
	m.bypassProxy = p
	port := p.Port()
	m.mu.Unlock()
	return port, nil
}

// StopBypassProxy closes the DNS-safe physical-layer bypass SOCKS5 bridge if running.
func (m *Manager) StopBypassProxy() {
	m.mu.Lock()
	p := m.bypassProxy
	m.bypassProxy = nil
	m.mu.Unlock()
	if p != nil {
		_ = p.Close()
	}
}

// Prepared returns a snapshot of the most recent pre-TUN host networking info.
func (m *Manager) Prepared() PreparedInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.prepared.PhysicalInterface != "" || m.prepared.PhysicalIfIndex > 0 {
		return m.prepared
	}
	return m.lastPhysical
}

// BypassInfo returns the current TUN bypass parameters for out-of-band server tests and Aether scans.
func (m *Manager) BypassInfo() BypassInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	phys := m.prepared
	if phys.PhysicalInterface == "" && phys.PhysicalIfIndex == 0 {
		phys = m.lastPhysical
	}
	mark := m.soMark
	if m.active && mark <= 0 {
		mark = 255
	}
	var resolvePort int
	if m.bypassProxy != nil {
		resolvePort = m.bypassProxy.Port()
	}
	return BypassInfo{
		Active:            m.active,
		SOMark:            mark,
		PhysicalInterface: phys.PhysicalInterface,
		PhysicalIfIndex:   phys.PhysicalIfIndex,
		PhysicalGateway:   phys.PhysicalGateway,
		SOCKSPort:         m.bypassPort,
		ResolveSOCKSPort:  resolvePort,
	}
}

// Capabilities inspects OS and container/host permissions for TUN mode.
func (m *Manager) Capabilities() Capabilities {
	m.mu.Lock()
	fn := m.capsOverride
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return m.detectCapabilities()
}

// Prepare captures pre-TUN physical gateway / DNS / interface state before Xray starts.
func (m *Manager) Prepare(ctx context.Context, cfg model.TUNSettings) (PreparedInfo, error) {
	m.mu.Lock()
	hasOverride := m.setupOverride != nil
	m.mu.Unlock()
	if hasOverride {
		info := PreparedInfo{InterfaceName: NormalizeInterfaceName(runtime.GOOS, cfg.InterfaceName)}
		m.mu.Lock()
		m.prepared = info
		m.mu.Unlock()
		return info, nil
	}
	return m.preparePlatform(ctx, cfg)
}

// Setup configures TUN interface addresses, bypass routes, and OS DNS after Xray starts.
func (m *Manager) Setup(ctx context.Context, cfg model.TUNSettings, serverIPs []string) error {
	m.mu.Lock()
	fn := m.setupOverride
	m.mu.Unlock()
	if fn != nil {
		if err := fn(ctx, cfg, serverIPs); err != nil {
			return err
		}
		mark := cfg.SOFMark
		if mark <= 0 {
			mark = 255
		}
		m.mu.Lock()
		m.active = true
		m.soMark = mark
		if cfg.RouteTable > 0 {
			m.routeTable = cfg.RouteTable
		}
		m.mu.Unlock()
		return nil
	}
	return m.setupPlatform(ctx, cfg, serverIPs)
}

// Cleanup removes any TUN policy rules, bypass routes, and DNS overrides installed by c2ray.
func (m *Manager) Cleanup() error {
	m.StopBypassProxy()
	m.mu.Lock()
	fn := m.cleanupOverride
	m.mu.Unlock()
	if fn != nil {
		err := fn()
		m.mu.Lock()
		m.active = false
		m.bypassPort = 0
		m.mu.Unlock()
		return err
	}
	err := m.cleanupPlatform()
	m.mu.Lock()
	m.bypassPort = 0
	m.mu.Unlock()
	return err
}

// InstallWintun downloads, verifies SHA-256, and installs wintun.dll on Windows.
func (m *Manager) InstallWintun(ctx context.Context, opts WintunInstallOptions) (string, error) {
	binDir, tmpDir := m.paths()
	if strings.TrimSpace(opts.BinDir) == "" {
		opts.BinDir = binDir
	}
	if strings.TrimSpace(opts.TmpDir) == "" {
		opts.TmpDir = tmpDir
	}
	return installWintun(ctx, opts)
}

// WaitForPIDExit waits up to timeout for an existing process PID to terminate.
func WaitForPIDExit(pid int, timeout time.Duration) {
	waitForPIDExit(pid, timeout)
}

// ElevateSelf relaunches the current c2ray executable with Windows Administrator UAC elevation.
func ElevateSelf(dataDir string) error {
	return elevateSelf(dataDir)
}

// BuildElevatedArgs prepares CLI flags for an elevated restart, stripping any stale -wait-pid,
// preserving existing flags, pinning -data-dir if absent, and appending -wait-pid <currentPID>.
func BuildElevatedArgs(origArgs []string, dataDir string, currentPID int) []string {
	out := make([]string, 0, len(origArgs)+4)
	hasDataDir := false
	skipNext := false

	for _, arg := range origArgs {
		if skipNext {
			skipNext = false
			continue
		}
		trimmed := strings.TrimSpace(arg)
		if trimmed == "-wait-pid" || trimmed == "--wait-pid" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(trimmed, "-wait-pid=") || strings.HasPrefix(trimmed, "--wait-pid=") {
			continue
		}
		if trimmed == "-data-dir" || trimmed == "--data-dir" ||
			strings.HasPrefix(trimmed, "-data-dir=") || strings.HasPrefix(trimmed, "--data-dir=") {
			hasDataDir = true
		}
		out = append(out, arg)
	}

	if !hasDataDir && strings.TrimSpace(dataDir) != "" {
		out = append(out, "-data-dir", dataDir)
	}
	if currentPID > 0 {
		out = append(out, "-wait-pid", strconv.Itoa(currentPID))
	}
	return out
}
