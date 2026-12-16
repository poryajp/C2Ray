//go:build windows

package spoof

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"
)

// CleanupStaleFirewall is a no-op on Windows (WinDivert filters are handle-scoped).
func CleanupStaleFirewall() {}

func startInboundObserver(ctx context.Context, targetIP string, targetPort uint16, opts EngineOptions) (*inboundObserver, error) {
	filter := fmt.Sprintf(
		"inbound and ip and ((tcp and ip.SrcAddr == %s and tcp.SrcPort == %d) or (icmp and (icmp.Type == 3 or icmp.Type == 11 or icmp.Type == 12)))",
		targetIP, targetPort,
	)
	h, err := openWinDivert(opts.DriverDir, filter, wdLayerNetwork, 0, wdFlagSniff)
	if err != nil {
		return nil, fmt.Errorf("WinDivert sniff observer Open(%q) failed: %w", filter, err)
	}

	obs := &inboundObserver{
		ports:  make(map[uint16]portObservation),
		stopCh: make(chan struct{}),
		closeFn: func() {
			_ = h.Shutdown(wdShutdownBoth)
			_ = windows.CancelIoEx(h.h, nil)
			_ = h.Close()
		},
	}

	obs.wg.Add(1)
	go func() {
		defer obs.wg.Done()
		buf := make([]byte, wdMTUMax)
		var addr wdAddress
		for {
			n, rerr := h.Recv(buf, &addr)
			if rerr != nil {
				if isWinDivertStopErr(rerr) || ctx.Err() != nil {
					return
				}
				return
			}
			if n == 0 {
				continue
			}
			obs.recordPacket(buf[:n])
		}
	}()

	return obs, nil
}
