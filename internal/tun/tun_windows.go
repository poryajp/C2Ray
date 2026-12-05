//go:build windows

package tun

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"c2ray/internal/model"
)

type mibIPForwardRow struct {
	DwForwardDest      uint32
	DwForwardMask      uint32
	DwForwardPolicy    uint32
	DwForwardNextHop   uint32
	DwForwardIfIndex   uint32
	DwForwardType      uint32
	DwForwardProto     uint32
	DwForwardAge       uint32
	DwForwardNextHopAS uint32
	DwForwardMetric1   uint32
	DwForwardMetric2   uint32
	DwForwardMetric3   uint32
	DwForwardMetric4   uint32
	DwForwardMetric5   uint32
}

var (
	modIPHelper           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute      = modIPHelper.NewProc("GetBestRoute")
	procGetIpForwardTable = modIPHelper.NewProc("GetIpForwardTable")
)

func (m *Manager) detectCapabilities() Capabilities {
	binDir, _ := m.paths()
	ver := m.currentXrayVersion()

	isAdmin := windows.GetCurrentProcessToken().IsElevated()
	driverReady := false
	if strings.TrimSpace(binDir) != "" {
		if fi, err := os.Stat(filepath.Join(binDir, "wintun.dll")); err == nil && !fi.IsDir() && fi.Size() > 0 {
			driverReady = true
		}
	}
	xrayOK := IsXrayNativeTUNVersion("windows", ver)

	caps := Capabilities{
		OS:               runtime.GOOS,
		AdminPrivileges:  isAdmin,
		DriverReady:      driverReady,
		ToolsReady:       true,
		XrayVersionOK:    xrayOK,
		CanInstallDriver: !driverReady && strings.TrimSpace(binDir) != "",
		CanElevate:       !isAdmin,
	}

	var missing []string
	if !isAdmin {
		missing = append(missing, "Administrator privileges required")
	}
	if !driverReady {
		missing = append(missing, "wintun.dll missing in bin directory")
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

func getDefaultIPv4RouteWindows() (gateway string, ifIndex uint32, err error) {
	// 1.1.1.1 in network byte order (0x01010101 is symmetric across endianness).
	var row mibIPForwardRow
	r1, _, callErr := procGetBestRoute.Call(
		uintptr(0x01010101),
		uintptr(0),
		uintptr(unsafe.Pointer(&row)),
	)
	if r1 != 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return "", 0, fmt.Errorf("GetBestRoute failed (code %d): %w", r1, callErr)
		}
		return "", 0, fmt.Errorf("GetBestRoute failed with code %d", r1)
	}
	b := (*[4]byte)(unsafe.Pointer(&row.DwForwardNextHop))
	gw := net.IPv4(b[0], b[1], b[2], b[3]).String()
	if row.DwForwardNextHop == 0 {
		gw = ""
	}
	return gw, row.DwForwardIfIndex, nil
}

func getBestPhysicalIPv4RouteWindows(excludeIface string) (gateway, ifaceName string, ifIndex uint32, err error) {
	var size uint32
	r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size > 0 && (r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || r1 == 0) {
		buf := make([]byte, size)
		r2, _, _ := procGetIpForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			1,
		)
		if r2 == 0 && len(buf) >= 4 {
			numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
			rowSize := unsafe.Sizeof(mibIPForwardRow{})
			bestMetric := uint32(0xffffffff)
			found := false
			for i := uint32(0); i < numEntries; i++ {
				off := 4 + uintptr(i)*rowSize
				if off+rowSize > uintptr(len(buf)) {
					break
				}
				row := (*mibIPForwardRow)(unsafe.Pointer(&buf[off]))
				if row.DwForwardDest != 0 || row.DwForwardMask != 0 || row.DwForwardNextHop == 0 {
					continue
				}
				ifc, ifErr := net.InterfaceByIndex(int(row.DwForwardIfIndex))
				if ifErr != nil || ifc == nil {
					continue
				}
				if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
					continue
				}
				if isLikelyTUNInterface(ifc.Name, excludeIface) {
					continue
				}
				if !found || row.DwForwardMetric1 < bestMetric {
					bestMetric = row.DwForwardMetric1
					b := (*[4]byte)(unsafe.Pointer(&row.DwForwardNextHop))
					gateway = net.IPv4(b[0], b[1], b[2], b[3]).String()
					ifaceName = ifc.Name
					ifIndex = row.DwForwardIfIndex
					found = true
				}
			}
			if found {
				return gateway, ifaceName, ifIndex, nil
			}
		}
	}

	gw, idx, fallbackErr := getDefaultIPv4RouteWindows()
	if fallbackErr != nil {
		return "", "", 0, fallbackErr
	}
	if ifc, ifErr := net.InterfaceByIndex(int(idx)); ifErr == nil && ifc != nil {
		if isLikelyTUNInterface(ifc.Name, excludeIface) {
			return "", "", 0, fmt.Errorf("default route points to TUN interface %q", ifc.Name)
		}
		ifaceName = ifc.Name
	}
	return gw, ifaceName, idx, nil
}

func (m *Manager) preparePlatform(_ context.Context, cfg model.TUNSettings) (PreparedInfo, error) {
	info := PreparedInfo{
		InterfaceName: NormalizeInterfaceName("windows", cfg.InterfaceName),
	}
	if gw, ifName, ifIdx, err := getBestPhysicalIPv4RouteWindows(info.InterfaceName); err == nil {
		info.PhysicalGateway = gw
		info.PhysicalInterface = ifName
		info.PhysicalIfIndex = ifIdx
	}
	m.mu.Lock()
	if info.PhysicalGateway == "" && info.PhysicalInterface == "" && info.PhysicalIfIndex == 0 &&
		(m.lastPhysical.PhysicalGateway != "" || m.lastPhysical.PhysicalInterface != "" || m.lastPhysical.PhysicalIfIndex > 0) {
		info.PhysicalGateway = m.lastPhysical.PhysicalGateway
		info.PhysicalInterface = m.lastPhysical.PhysicalInterface
		info.PhysicalIfIndex = m.lastPhysical.PhysicalIfIndex
	} else if info.PhysicalGateway != "" || info.PhysicalInterface != "" || info.PhysicalIfIndex > 0 {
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

	ifaceName := NormalizeInterfaceName("windows", cfg.InterfaceName)

	// Wait briefly for Xray's Wintun adapter to appear.
	ready := false
	for i := 0; i < 100; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ifaces, err := net.Interfaces(); err == nil {
			for _, ifc := range ifaces {
				if strings.EqualFold(ifc.Name, ifaceName) {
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
		return fmt.Errorf("Wintun interface %q did not appear within 10s", ifaceName)
	}

	m.mu.Lock()
	prep := m.prepared
	lastPhys := m.lastPhysical
	m.mu.Unlock()

	if prep.PhysicalGateway == "" {
		if gw, ifName, ifIdx, err := getBestPhysicalIPv4RouteWindows(ifaceName); err == nil && gw != "" {
			prep.PhysicalGateway = gw
			prep.PhysicalInterface = ifName
			prep.PhysicalIfIndex = ifIdx
			m.mu.Lock()
			m.prepared = prep
			m.lastPhysical = prep
			m.mu.Unlock()
		} else if lastPhys.PhysicalGateway != "" {
			prep.PhysicalGateway = lastPhys.PhysicalGateway
			prep.PhysicalInterface = lastPhys.PhysicalInterface
			prep.PhysicalIfIndex = lastPhys.PhysicalIfIndex
		}
	}

	var applied []persistedRoute
	if prep.PhysicalGateway != "" && len(serverIPs) > 0 {
		seen := map[string]bool{}
		for _, raw := range serverIPs {
			cidr, isV4, ok := normalizePublicCIDR(raw)
			if !ok || !isV4 || seen[cidr] {
				continue
			}
			seen[cidr] = true
			ipStr, maskStr, convErr := cidrToIPAndMask(cidr)
			if convErr != nil {
				continue
			}
			args := []string{"add", ipStr, "mask", maskStr, prep.PhysicalGateway, "metric", "5"}
			if prep.PhysicalIfIndex > 0 {
				args = append(args, "if", strconv.FormatUint(uint64(prep.PhysicalIfIndex), 10))
			}
			if out, err := exec.CommandContext(ctx, "route", args...).CombinedOutput(); err == nil {
				applied = append(applied, persistedRoute{
					CIDR:    cidr,
					Gateway: prep.PhysicalGateway,
					IfIndex: prep.PhysicalIfIndex,
				})
			} else {
				_ = out
			}
		}
	}

	_ = m.saveState(persistedState{
		OS:            "windows",
		InterfaceName: ifaceName,
		BypassRoutes:  applied,
	})

	mark := cfg.SOFMark
	if mark <= 0 {
		mark = 255
	}
	m.mu.Lock()
	m.active = true
	m.soMark = mark
	m.mu.Unlock()
	return nil
}

func (m *Manager) cleanupPlatform() error {
	st, _ := m.loadState()
	if st != nil {
		for _, r := range st.BypassRoutes {
			ipStr, maskStr, err := cidrToIPAndMask(r.CIDR)
			if err != nil {
				continue
			}
			args := []string{"delete", ipStr, "mask", maskStr}
			if r.Gateway != "" {
				args = append(args, r.Gateway)
			}
			_ = exec.Command("route", args...).Run()
		}
	}
	m.clearState()
	m.mu.Lock()
	m.active = false
	m.mu.Unlock()
	return nil
}

func cidrToIPAndMask(cidr string) (string, string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ip == nil || ipNet == nil {
		return "", "", fmt.Errorf("invalid CIDR %q", cidr)
	}
	v4 := ipNet.IP.To4()
	if v4 == nil || len(ipNet.Mask) != 4 {
		return "", "", fmt.Errorf("not an IPv4 CIDR %q", cidr)
	}
	mask := net.IPv4(ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3])
	return v4.String(), mask.String(), nil
}
