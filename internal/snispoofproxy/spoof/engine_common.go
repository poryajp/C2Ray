package spoof

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

// EngineOptions configures platform-specific packet interception and injection.
type EngineOptions struct {
	DriverDir  string // Windows: directory containing WinDivert.dll + WinDivert64.sys
	QueueNum   uint16 // Linux: NFQUEUE queue number (default 222)
	BaseSOMark int    // Linux: base SO_MARK preserved on outbound/raw sockets (e.g. 255 in TUN mode)
}

// BuildClientHelloFilter constructs a strictly scoped WinDivert kernel filter
// matching only outbound IPv4 TCP TLS ClientHello packets on the given destination ports.
func BuildClientHelloFilter(ports []uint16) string {
	uniq := make(map[uint16]struct{}, len(ports))
	var list []uint16
	for _, p := range ports {
		if p == 0 {
			continue
		}
		if _, ok := uniq[p]; !ok {
			uniq[p] = struct{}{}
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		list = []uint16{443}
	}
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })

	parts := make([]string, len(list))
	for i, p := range list {
		parts[i] = fmt.Sprintf("tcp.DstPort == %d", p)
	}
	portExpr := strings.Join(parts, " or ")
	return fmt.Sprintf(
		"outbound and ip and tcp and (%s) and tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01",
		portExpr,
	)
}

// flowRegistration tracks an outbound connection owned by our local proxy.
type flowRegistration struct {
	dropOverride      *packet.DropSpec
	decoySNI          string
	exactDecoyPayload []byte
	exactDecoySNI     string
	rtoMode           bool
	outCount          atomic.Int32
	firstSeq          atomic.Uint32
	sidMu             sync.Mutex
	realSID           []byte
	decoySID          []byte
	decoySentCh       chan struct{}
	decoySentOnce     sync.Once
	tailSentCh        <-chan struct{}
	doneCh            chan struct{}
	claimOnce         sync.Once
	doneOnce          sync.Once
}

// Engine intercepts outbound TLS ClientHello packets belonging to registered local
// sockets, injects a decoy packet with authentic TCP Seq/Ack/TSval and an asymmetric
// drop mechanism, waits briefly, and releases the real ClientHello.
type Engine struct {
	platform   platformEngine
	cfg        config.SpoofConfig
	opts       EngineOptions
	dryRun     bool
	gen        *decoy.Generator
	logger     *slog.Logger
	activeSpec atomic.Value // packet.DropSpec

	flowsMu sync.Mutex
	flows   map[uint16]*flowRegistration

	sendMu   sync.Mutex
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopCh   chan struct{}
}

// SetActiveSpec updates the active DropSpec used for subsequent connections.
func (e *Engine) SetActiveSpec(spec packet.DropSpec) {
	e.activeSpec.Store(spec)
}

// ActiveSpec returns the currently active DropSpec.
func (e *Engine) ActiveSpec() packet.DropSpec {
	return e.activeSpec.Load().(packet.DropSpec)
}

// RegisterFlow registers a local source port owned by sni-spoof before sending
// the ClientHello so the engine knows to inject a decoy for this connection.
func (e *Engine) RegisterFlow(localPort uint16, override *packet.DropSpec, decoySNI string) <-chan struct{} {
	_, doneCh := e.RegisterFlowD222(localPort, override, decoySNI, nil, nil)
	return doneCh
}

// RegisterFlowD222 registers a local source port for Decoy222 mode with an exact decoy payload
// (matching rec1's byte length) and optional tailSentCh coordination.
func (e *Engine) RegisterFlowD222(
	localPort uint16,
	override *packet.DropSpec,
	decoySNI string,
	exactDecoyPayload []byte,
	tailSentCh <-chan struct{},
) (<-chan struct{}, <-chan struct{}) {
	var exactCopy []byte
	if len(exactDecoyPayload) > 0 {
		exactCopy = append([]byte(nil), exactDecoyPayload...)
	}
	reg := &flowRegistration{
		dropOverride:      override,
		decoySNI:          decoySNI,
		exactDecoyPayload: exactCopy,
		exactDecoySNI:     decoySNI,
		decoySentCh:       make(chan struct{}),
		tailSentCh:        tailSentCh,
		doneCh:            make(chan struct{}),
	}
	e.flowsMu.Lock()
	e.flows[localPort] = reg
	e.flowsMu.Unlock()
	return reg.decoySentCh, reg.doneCh
}

// UnregisterFlow removes the local source port registration and ensures channels are closed.
func (e *Engine) UnregisterFlow(localPort uint16) {
	e.flowsMu.Lock()
	reg, ok := e.flows[localPort]
	if ok {
		delete(e.flows, localPort)
	}
	e.flowsMu.Unlock()
	if ok {
		reg.decoySentOnce.Do(func() { close(reg.decoySentCh) })
		reg.doneOnce.Do(func() { close(reg.doneCh) })
	}
}

// FlowOutCount returns how many outbound ClientHello segments matched on localPort.
func (e *Engine) FlowOutCount(localPort uint16) int {
	e.flowsMu.Lock()
	reg, ok := e.flows[localPort]
	e.flowsMu.Unlock()
	if !ok {
		return 0
	}
	return int(reg.outCount.Load())
}

// FlowSessionIDs returns copies of the real and decoy ClientHello legacy_session_id bytes
// recorded for localPort.
func (e *Engine) FlowSessionIDs(localPort uint16) (realSID, decoySID []byte) {
	e.flowsMu.Lock()
	reg, ok := e.flows[localPort]
	e.flowsMu.Unlock()
	if !ok {
		return nil, nil
	}
	reg.sidMu.Lock()
	defer reg.sidMu.Unlock()
	if len(reg.realSID) > 0 {
		realSID = append([]byte(nil), reg.realSID...)
	}
	if len(reg.decoySID) > 0 {
		decoySID = append([]byte(nil), reg.decoySID...)
	}
	return realSID, decoySID
}

func (e *Engine) lookupFlow(localPort uint16) (*flowRegistration, bool) {
	e.flowsMu.Lock()
	reg, ok := e.flows[localPort]
	e.flowsMu.Unlock()
	return reg, ok
}

func (e *Engine) computeDelayMs(spec packet.DropSpec) int {
	delayMs := spec.DelayOverrideMs
	if delayMs <= 0 && !spec.HasDelayOverride {
		delayMs = e.cfg.InjectDelayMinMs
		if e.cfg.InjectDelayMaxMs > e.cfg.InjectDelayMinMs {
			if d, derr := decoy.CryptoRandInt(e.cfg.InjectDelayMaxMs - e.cfg.InjectDelayMinMs + 1); derr == nil {
				delayMs += d
			}
		}
	}
	return delayMs
}
