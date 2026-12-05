//go:build linux

package tun

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"c2ray/internal/model"
)

func (m *Manager) detectCapabilities() Capabilities {
	caps := Capabilities{
		OS:            runtime.GOOS,
		XrayVersionOK: true,
	}

	if _, err := os.Stat("/dev/net/tun"); err == nil {
		caps.TunDevice = true
	}
	if _, err := exec.LookPath("ip"); err == nil {
		caps.IPCommand = true
	}
	caps.NetAdmin = hasCapNetAdmin()
	caps.AdminPrivileges = caps.NetAdmin
	caps.DriverReady = caps.TunDevice
	caps.ToolsReady = caps.IPCommand

	var missing []string
	if !caps.TunDevice {
		missing = append(missing, "/dev/net/tun missing")
	}
	if !caps.NetAdmin {
		missing = append(missing, "CAP_NET_ADMIN missing")
	}
	if !caps.IPCommand {
		missing = append(missing, "ip (iproute2) not found")
	}

	if len(missing) == 0 {
		caps.Supported = true
	} else {
		caps.Reason = strings.Join(missing, "; ")
	}
	return caps
}

func (m *Manager) preparePlatform(_ context.Context, cfg model.TUNSettings) (PreparedInfo, error) {
	info := PreparedInfo{
		InterfaceName: NormalizeInterfaceName("linux", cfg.InterfaceName),
	}
	m.mu.Lock()
	m.prepared = info
	m.mu.Unlock()
	return info, nil
}

func hasCapNetAdmin() bool {
	if os.Geteuid() == 0 {
		data, err := os.ReadFile("/proc/self/status")
		if err != nil {
			return true
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
				if val, err := strconv.ParseUint(hexStr, 16, 64); err == nil {
					// CAP_NET_ADMIN is capability bit 12
					return (val & (1 << 12)) != 0
				}
			}
		}
		return true
	}
	return false
}

func (m *Manager) setupPlatform(ctx context.Context, cfg model.TUNSettings, serverIPs []string) error {
	caps := m.detectCapabilities()
	if !caps.Supported {
		return fmt.Errorf("TUN unsupported: %s", caps.Reason)
	}

	iface := NormalizeInterfaceName("linux", cfg.InterfaceName)

	// Wait briefly for Xray to create the TUN network interface.
	ready := false
	for i := 0; i < 100; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := os.Stat("/sys/class/net/" + iface); err == nil {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return fmt.Errorf("TUN interface %q did not appear within 10s", iface)
	}

	_ = m.cleanupPlatform()
	if cfg.RouteTable > 0 {
		cleanupRouteTable(cfg.RouteTable)
	}

	plan := BuildRoutePlan(cfg, serverIPs)
	for _, args := range plan.Commands {
		cmd := exec.CommandContext(ctx, "ip", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = m.cleanupPlatform()
			if cfg.RouteTable > 0 {
				cleanupRouteTable(cfg.RouteTable)
			}
			return fmt.Errorf("ip %s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}

	table := cfg.RouteTable
	if table <= 0 {
		table = 100
	}
	mark := cfg.SOFMark
	if mark <= 0 {
		mark = 255
	}
	m.mu.Lock()
	m.active = true
	m.routeTable = table
	m.soMark = mark
	m.mu.Unlock()
	return nil
}

func (m *Manager) cleanupPlatform() error {
	m.mu.Lock()
	table := m.routeTable
	if table <= 0 {
		table = 100
	}
	m.active = false
	m.mu.Unlock()

	cleanupRouteTable(table)
	return nil
}

func cleanupRouteTable(table int) {
	if _, err := exec.LookPath("ip"); err != nil {
		return
	}
	if table <= 0 {
		table = 100
	}
	// Remove any rules at c2ray preferences (9000, 9005, 9010, 9100) idempotently.
	for _, pref := range []string{"9000", "9005", "9010", "9100"} {
		for i := 0; i < 16; i++ {
			cmd := exec.Command("ip", "rule", "del", "pref", pref)
			if err := cmd.Run(); err != nil {
				break
			}
		}
	}
	if err := exec.Command("ip", "route", "flush", "table", fmt.Sprintf("%d", table)).Run(); err != nil {
		// Flushing an already-empty table returns non-zero on some kernels; ignore quietly.
		_ = err
	}
}
