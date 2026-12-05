//go:build darwin

package tun

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"c2ray/internal/model"
)

func (m *Manager) detectCapabilities() Capabilities {
	ver := m.currentXrayVersion()
	isRoot := os.Geteuid() == 0

	_, hasRoute := exec.LookPath("route")
	_, hasIfconfig := exec.LookPath("ifconfig")
	_, hasNetworkSetup := exec.LookPath("networksetup")
	toolsReady := hasRoute == nil && hasIfconfig == nil && hasNetworkSetup == nil
	xrayOK := IsXrayNativeTUNVersion("darwin", ver)

	caps := Capabilities{
		OS:              runtime.GOOS,
		AdminPrivileges: isRoot,
		DriverReady:     true, // macOS ships built-in utun kernel support
		ToolsReady:      toolsReady,
		XrayVersionOK:   xrayOK,
	}

	var missing []string
	if !isRoot {
		missing = append(missing, "root (sudo) privileges required")
	}
	if !toolsReady {
		missing = append(missing, "macOS network tools (route/ifconfig/networksetup) missing")
	}
	if !xrayOK {
		if strings.TrimSpace(ver) == "" {
			missing = append(missing, "Xray-core v26.10+ not installed")
		} else {
			missing = append(missing, fmt.Sprintf("Xray-core v26.10+ required (installed v%s)", ver))
		}
	}

	if len(missing) == 0 {
		caps.Supported = true
	} else {
		caps.Reason = strings.Join(missing, "; ")
	}
	return caps
}

func pickFreeUtunName(requested string) string {
	used := map[string]bool{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			used[ifc.Name] = true
		}
	}
	norm := NormalizeInterfaceName("darwin", requested)
	if !used[norm] {
		return norm
	}
	for idx := 10; idx <= 250; idx++ {
		cand := fmt.Sprintf("utun%d", idx)
		if !used[cand] {
			return cand
		}
	}
	return norm
}

func detectDarwinPrimaryNetwork(ctx context.Context) (gateway, bsdIface, serviceName string) {
	out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").CombinedOutput()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "gateway:") {
				gateway = strings.TrimSpace(strings.TrimPrefix(trimmed, "gateway:"))
			} else if strings.HasPrefix(trimmed, "interface:") {
				bsdIface = strings.TrimSpace(strings.TrimPrefix(trimmed, "interface:"))
			}
		}
	}
	if bsdIface != "" {
		serviceName = mapBSDDeviceToNetworkService(ctx, bsdIface)
	}
	return gateway, bsdIface, serviceName
}

func mapBSDDeviceToNetworkService(ctx context.Context, device string) string {
	out, err := exec.CommandContext(ctx, "networksetup", "-listallhardwareports").CombinedOutput()
	if err != nil {
		return ""
	}
	var currentPort string
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Hardware Port:") {
			currentPort = strings.TrimSpace(strings.TrimPrefix(trimmed, "Hardware Port:"))
		} else if strings.HasPrefix(trimmed, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(trimmed, "Device:"))
			if dev == device && currentPort != "" {
				return currentPort
			}
		}
	}
	return ""
}

func getDarwinServiceDNS(ctx context.Context, service string) []string {
	if service == "" {
		return nil
	}
	out, err := exec.CommandContext(ctx, "networksetup", "-getdnsservers", service).CombinedOutput()
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(string(out))
	if text == "" || strings.Contains(strings.ToLower(text), "there aren't any dns servers") {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if net.ParseIP(s) != nil {
			servers = append(servers, s)
		}
	}
	return servers
}

func setDarwinServiceDNS(service string, servers []string) error {
	if service == "" {
		return nil
	}
	args := []string{"-setdnsservers", service}
	if len(servers) == 0 {
		args = append(args, "Empty")
	} else {
		args = append(args, servers...)
	}
	return exec.Command("networksetup", args...).Run()
}

func (m *Manager) preparePlatform(ctx context.Context, cfg model.TUNSettings) (PreparedInfo, error) {
	gw, ifName, svc := detectDarwinPrimaryNetwork(ctx)
	info := PreparedInfo{
		InterfaceName:     pickFreeUtunName(cfg.InterfaceName),
		PhysicalGateway:   gw,
		PhysicalInterface: ifName,
		NetworkService:    svc,
	}
	if ifName != "" {
		if ifc, err := net.InterfaceByName(ifName); err == nil && ifc != nil {
			info.PhysicalIfIndex = uint32(ifc.Index)
		}
	}
	m.mu.Lock()
	if (info.PhysicalInterface == "" || isLikelyTUNInterface(info.PhysicalInterface, info.InterfaceName)) &&
		(m.lastPhysical.PhysicalInterface != "" || m.lastPhysical.PhysicalIfIndex > 0) {
		info.PhysicalGateway = m.lastPhysical.PhysicalGateway
		info.PhysicalInterface = m.lastPhysical.PhysicalInterface
		info.PhysicalIfIndex = m.lastPhysical.PhysicalIfIndex
		info.NetworkService = m.lastPhysical.NetworkService
	} else if info.PhysicalInterface != "" && !isLikelyTUNInterface(info.PhysicalInterface, info.InterfaceName) {
		m.lastPhysical = info
	}
	m.prepared = info
	m.mu.Unlock()
	return info, nil
}

func (m *Manager) setupPlatform(ctx context.Context, cfg model.TUNSettings, serverIPs []string) error {
	caps := m.detectCapabilities()
	if !caps.Supported {
		return fmt.Errorf("TUN unsupported: %s", caps.Reason)
	}

	m.mu.Lock()
	prep := m.prepared
	m.mu.Unlock()

	ifaceName := prep.InterfaceName
	if !darwinUtunRe.MatchString(ifaceName) {
		ifaceName = NormalizeInterfaceName("darwin", cfg.InterfaceName)
	}

	// Wait briefly for Xray to create the utun interface.
	ready := false
	for i := 0; i < 100; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ifaces, err := net.Interfaces(); err == nil {
			for _, ifc := range ifaces {
				if ifc.Name == ifaceName {
					ready = true
					break
				}
			}
		}
		if ready {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return fmt.Errorf("macOS utun interface %q did not appear within 10s", ifaceName)
	}

	if prep.PhysicalGateway == "" || prep.NetworkService == "" {
		gw, ifName, svc := detectDarwinPrimaryNetwork(ctx)
		if prep.PhysicalGateway == "" {
			prep.PhysicalGateway = gw
		}
		if prep.PhysicalInterface == "" {
			prep.PhysicalInterface = ifName
		}
		if prep.NetworkService == "" {
			prep.NetworkService = svc
		}
	}

	st := persistedState{
		OS:                "darwin",
		InterfaceName:     ifaceName,
		MacNetworkService: prep.NetworkService,
	}

	if cfg.DNSHijack && prep.NetworkService != "" {
		st.MacPrevDNS = getDarwinServiceDNS(ctx, prep.NetworkService)
		dnsTarget := gatewayIPFromCIDR(cfg.Address)
		if dnsTarget == "" {
			dnsTarget = "1.1.1.1"
		}
		if err := setDarwinServiceDNS(prep.NetworkService, []string{dnsTarget}); err == nil {
			st.MacDNSChanged = true
		}
	}

	if prep.PhysicalGateway != "" && len(serverIPs) > 0 {
		seen := map[string]bool{}
		for _, raw := range serverIPs {
			cidr, isV4, ok := normalizePublicCIDR(raw)
			if !ok || !isV4 || seen[cidr] {
				continue
			}
			seen[cidr] = true
			if err := exec.CommandContext(ctx, "route", "-n", "add", "-net", cidr, prep.PhysicalGateway).Run(); err == nil {
				st.BypassRoutes = append(st.BypassRoutes, persistedRoute{
					CIDR:    cidr,
					Gateway: prep.PhysicalGateway,
				})
			}
		}
	}

	_ = m.saveState(st)
	m.mu.Lock()
	m.active = true
	m.mu.Unlock()
	return nil
}

func (m *Manager) cleanupPlatform() error {
	st, _ := m.loadState()
	if st != nil {
		for _, r := range st.BypassRoutes {
			args := []string{"-n", "delete", "-net", r.CIDR}
			if r.Gateway != "" {
				args = append(args, r.Gateway)
			}
			_ = exec.Command("route", args...).Run()
		}
		if st.MacDNSChanged && st.MacNetworkService != "" {
			_ = setDarwinServiceDNS(st.MacNetworkService, st.MacPrevDNS)
		}
	}
	m.clearState()
	m.mu.Lock()
	m.active = false
	m.mu.Unlock()
	return nil
}
