//go:build linux

package driver

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

func resolveDriverDirPlatform(_ string) (string, bool) {
	return "", true
}

func hasLinuxCap(capBit uint) bool {
	if os.Geteuid() == 0 {
		data, err := os.ReadFile("/proc/self/status")
		if err != nil {
			return true
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
				if val, err := strconv.ParseUint(hexStr, 16, 64); err == nil {
					return (val & (1 << capBit)) != 0
				}
			}
		}
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			if val, err := strconv.ParseUint(hexStr, 16, 64); err == nil {
				return (val & (1 << capBit)) != 0
			}
		}
	}
	return false
}

func probeFirewallBackend() (backend string, ready bool) {
	if c, err := nftables.New(); err == nil {
		if _, err := c.ListTables(); err == nil {
			return "nfqueue-nftables", true
		}
	}
	for _, bin := range []string{"iptables", "iptables-legacy"} {
		if _, err := exec.LookPath(bin); err == nil {
			return "nfqueue-iptables", true
		}
	}
	return "nfqueue-nftables", false
}

func probeNFQueue() bool {
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      65432,
		MaxPacketLen: 128,
		MaxQueueLen:  16,
		Copymode:     nfqueue.NfQnlCopyNone,
	})
	if err == nil {
		_ = nf.Close()
		return true
	}
	if _, statErr := os.Stat("/proc/net/netfilter/nfnetlink_queue"); statErr == nil {
		return true
	}
	return false
}

func probeRawSocket() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

func detectPlatform(_ string) Capabilities {
	// CAP_NET_ADMIN = 12, CAP_NET_RAW = 13
	netAdmin := hasLinuxCap(12)
	netRaw := hasLinuxCap(13) || probeRawSocket()
	backend, fwReady := probeFirewallBackend()
	nfqReady := false
	if netAdmin {
		nfqReady = probeNFQueue()
	}

	caps := Capabilities{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Backend:         backend,
		AdminPrivileges: netAdmin,
		NetRaw:          netRaw,
		DriverReady:     nfqReady,
		FirewallReady:   fwReady,
		DriverVersion:   "kernel-nfqueue",
	}

	var missing []string
	var hints []string
	if !netAdmin {
		missing = append(missing, "CAP_NET_ADMIN missing")
	}
	if !netRaw {
		missing = append(missing, "CAP_NET_RAW missing")
	}
	if !netAdmin || !netRaw {
		hints = append(hints,
			"Docker: add cap_add: [NET_ADMIN, NET_RAW] to docker-compose.yml.",
			"Linux host: run as root or grant capabilities: sudo setcap cap_net_admin,cap_net_raw+ep ./c2ray",
		)
	}
	if netAdmin && !nfqReady {
		missing = append(missing, "kernel nfnetlink_queue unavailable")
		hints = append(hints, "Run on host: sudo modprobe nfnetlink_queue nft_queue xt_NFQUEUE")
	}
	if !fwReady {
		missing = append(missing, "neither nftables netlink nor iptables CLI is available")
		hints = append(hints, "Install nftables or iptables in the container/host, and ensure NET_ADMIN is granted.")
	}

	if len(missing) == 0 {
		caps.Supported = true
	} else {
		caps.Reason = strings.Join(missing, "; ")
		caps.Hints = hints
	}
	return caps
}

func installPlatform(ctx context.Context, opts InstallOptions) (string, error) {
	if opts.OnProgress != nil {
		opts.OnProgress("verifying", 0, 0)
	}
	if _, err := exec.LookPath("modprobe"); err == nil {
		for _, mod := range []string{"nfnetlink_queue", "nft_queue", "xt_NFQUEUE"} {
			_ = exec.CommandContext(ctx, "modprobe", mod).Run()
		}
	}
	caps := detectPlatform("")
	if !caps.Supported {
		return "", fmt.Errorf("Linux NFQUEUE prerequisites not satisfied: %s", caps.Reason)
	}
	if opts.OnProgress != nil {
		opts.OnProgress("done", 1, 1)
	}
	return caps.Backend, nil
}
