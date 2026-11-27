package tun

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"

	"c2ray/internal/model"
)

// Capabilities describes whether the host/container supports TUN mode.
type Capabilities struct {
	Supported bool   `json:"supported"`
	OS        string `json:"os"`
	TunDevice bool   `json:"tun_device"`
	NetAdmin  bool   `json:"net_admin"`
	IPCommand bool   `json:"ip_command"`
	Reason    string `json:"reason,omitempty"`
}

// RoutePlan holds ordered `ip` subcommand argument lists for configuring policy routing.
type RoutePlan struct {
	Commands [][]string
}

// BuildRoutePlan computes the Linux iproute2 commands needed for TUN mode without routing loops.
func BuildRoutePlan(cfg model.TUNSettings, serverIPs []string) RoutePlan {
	iface := cfg.InterfaceName
	if iface == "" {
		iface = "c2ray0"
	}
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
			[]string{"rule", "add", "fwmark", fmt.Sprintf("%d", mark), "lookup", "main", "pref", "9000"},
		)
		// Bypass proxy server endpoints explicitly so connections to upstream servers never loop.
		seen := map[string]bool{}
		for _, ipStr := range serverIPs {
			ip := net.ParseIP(strings.TrimSpace(ipStr))
			if ip == nil || ip.IsLoopback() || ip.IsPrivate() {
				continue
			}
			cidr := ip.String() + "/32"
			if ip.To4() == nil {
				cidr = ip.String() + "/128"
			}
			if seen[cidr] {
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

// Manager supervises TUN device bring-up and deterministic policy route cleanup.
type Manager struct {
	mu              sync.Mutex
	active          bool
	routeTable      int
	capsOverride    func() Capabilities
	setupOverride   func(context.Context, model.TUNSettings, []string) error
	cleanupOverride func() error
}

// NewManager creates a cross-platform TUN Manager.
func NewManager() *Manager {
	return &Manager{routeTable: 100}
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

// Active reports whether TUN routing rules are currently installed.
func (m *Manager) Active() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Capabilities inspects OS and container permissions for TUN mode.
func (m *Manager) Capabilities() Capabilities {
	m.mu.Lock()
	fn := m.capsOverride
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return detectCapabilities()
}

// Setup configures TUN interface addresses and policy routes after Xray creates the TUN interface.
func (m *Manager) Setup(ctx context.Context, cfg model.TUNSettings, serverIPs []string) error {
	m.mu.Lock()
	fn := m.setupOverride
	m.mu.Unlock()
	if fn != nil {
		if err := fn(ctx, cfg, serverIPs); err != nil {
			return err
		}
		m.mu.Lock()
		m.active = true
		if cfg.RouteTable > 0 {
			m.routeTable = cfg.RouteTable
		}
		m.mu.Unlock()
		return nil
	}
	return m.setupPlatform(ctx, cfg, serverIPs)
}

// Cleanup removes any TUN policy rules and routes installed by c2ray.
func (m *Manager) Cleanup() error {
	m.mu.Lock()
	fn := m.cleanupOverride
	m.mu.Unlock()
	if fn != nil {
		err := fn()
		m.mu.Lock()
		m.active = false
		m.mu.Unlock()
		return err
	}
	return m.cleanupPlatform()
}
