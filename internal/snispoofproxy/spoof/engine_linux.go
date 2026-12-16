//go:build linux

package spoof

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

type platformEngine struct {
	nf       *nfqueue.Nfqueue
	fw       *firewallHandle
	raw      *rawInjector
	cancel   context.CancelFunc
	queueNum uint16
}

// NewEngine opens an NFQUEUE handle, installs an isolated nftables/iptables OUTPUT rule
// matching mark 0x4000, and starts the ClientHello interception loop.
func NewEngine(
	ctx context.Context,
	_ []uint16,
	cfg config.SpoofConfig,
	initialSpec packet.DropSpec,
	gen *decoy.Generator,
	dryRun bool,
	opts EngineOptions,
	logger *slog.Logger,
) (*Engine, error) {
	if logger == nil {
		logger = slog.Default()
	}
	qNum := opts.QueueNum
	if qNum == 0 {
		qNum = cfg.QueueNum
	}
	if qNum == 0 {
		qNum = 222
	}

	rawInj, err := newRawInjector(opts.BaseSOMark)
	if err != nil {
		return nil, err
	}

	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      qNum,
		MaxPacketLen: 0xFFFF,
		MaxQueueLen:  1024,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
	})
	if err != nil {
		_ = rawInj.Close()
		return nil, fmt.Errorf("open NFQUEUE(%d) failed: %w (ensure CAP_NET_ADMIN and nfnetlink_queue module)", qNum, err)
	}

	fw, err := setupFirewall(qNum)
	if err != nil {
		_ = nf.Close()
		_ = rawInj.Close()
		return nil, err
	}

	engCtx, cancel := context.WithCancel(ctx)
	e := &Engine{
		platform: platformEngine{
			nf:       nf,
			fw:       fw,
			raw:      rawInj,
			cancel:   cancel,
			queueNum: qNum,
		},
		cfg:    cfg,
		opts:   opts,
		dryRun: dryRun,
		gen:    gen,
		logger: logger,
		flows:  make(map[uint16]*flowRegistration),
		stopCh: make(chan struct{}),
	}
	e.activeSpec.Store(initialSpec)

	logger.Info("Linux NFQUEUE spoof engine opened",
		slog.Int("queue_num", int(qNum)),
		slog.Bool("nftables", fw.useNFT),
		slog.String("drop_mode", initialSpec.Name),
		slog.String("payload_mode", cfg.PayloadMode),
		slog.Bool("dry_run", dryRun),
	)

	hook := func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		pktID := *a.PacketID
		if a.Payload == nil || len(*a.Payload) == 0 {
			_ = nf.SetVerdict(pktID, nfqueue.NfAccept)
			return 0
		}
		raw := make([]byte, len(*a.Payload))
		copy(raw, *a.Payload)

		parsed, perr := packet.ParsePacket(raw)
		if perr != nil || len(parsed.Payload) < 6 || parsed.Payload[0] != 0x16 || parsed.Payload[5] != 0x01 {
			_ = nf.SetVerdict(pktID, nfqueue.NfAccept)
			return 0
		}

		reg, owned := e.lookupFlow(parsed.SrcPort)
		if !owned {
			_ = nf.SetVerdict(pktID, nfqueue.NfAccept)
			return 0
		}

		reg.outCount.Add(1)
		claimed := false
		reg.claimOnce.Do(func() {
			claimed = true
			reg.firstSeq.Store(parsed.Seq)
		})
		if !claimed {
			_ = nf.SetVerdict(pktID, nfqueue.NfAccept)
			if reg.rtoMode && parsed.Seq == reg.firstSeq.Load() {
				reg.doneOnce.Do(func() { close(reg.doneCh) })
			}
			return 0
		}

		spec := e.ActiveSpec()
		if reg.dropOverride != nil {
			spec = *reg.dropOverride
		}
		reg.rtoMode = spec.RTORetransmit

		if e.dryRun {
			e.logger.Info("dry-run: NFQUEUE intercepted ClientHello (no decoy injected)",
				slog.Int("src_port", int(parsed.SrcPort)),
				slog.String("dst_ip", parsed.DstIP.String()),
				slog.Int("dst_port", int(parsed.DstPort)),
				slog.Uint64("seq", uint64(parsed.Seq)),
				slog.Uint64("ack", uint64(parsed.Ack)),
				slog.Int("ttl", int(parsed.IPTTL)),
				slog.String("would_use_drop", spec.Name),
			)
			_ = nf.SetVerdict(pktID, nfqueue.NfAccept)
			reg.doneOnce.Do(func() { close(reg.doneCh) })
			return 0
		}

		e.wg.Add(1)
		go func(id uint32, heldRaw []byte, orig *packet.ParsedPacket, sp packet.DropSpec, r *flowRegistration) {
			defer e.wg.Done()
			defer func() {
				if !r.rtoMode {
					r.doneOnce.Do(func() { close(r.doneCh) })
				}
			}()
			e.handleFirstClientHello(engCtx, id, heldRaw, orig, sp, r)
		}(pktID, raw, parsed, spec, reg)
		return 0
	}

	errFn := func(err error) int {
		if engCtx.Err() == nil {
			logger.Debug("nfqueue recv callback error", slog.Any("error", err))
		}
		return 0
	}

	if err := nf.RegisterWithErrorFunc(engCtx, hook, errFn); err != nil {
		cancel()
		fw.Close()
		_ = nf.Close()
		_ = rawInj.Close()
		return nil, fmt.Errorf("register NFQUEUE hook: %w", err)
	}

	go func() {
		select {
		case <-engCtx.Done():
			_ = e.Close()
		case <-e.stopCh:
		}
	}()

	return e, nil
}

func (e *Engine) handleFirstClientHello(
	ctx context.Context,
	pktID uint32,
	heldRaw []byte,
	orig *packet.ParsedPacket,
	spec packet.DropSpec,
	reg *flowRegistration,
) {
	accept := func() {
		_ = e.platform.nf.SetVerdict(pktID, nfqueue.NfAccept)
	}
	drop := func() {
		_ = e.platform.nf.SetVerdict(pktID, nfqueue.NfDrop)
	}

	if spec.Kind == packet.DropControlReinject {
		accept()
		return
	}

	if spec.Kind == packet.DropControlDecoyOnly {
		decoyPayload, chosenSNI, err := e.gen.BuildMatched(reg.decoySNI, len(orig.Payload), spec.HexDecoy)
		if err != nil {
			e.logger.Warn("control decoy-only payload generation failed", slog.Any("error", err))
			drop()
			return
		}
		rSID, _ := decoy.ExtractClientHelloSessionID(orig.Payload)
		dSID, _ := decoy.ExtractClientHelloSessionID(decoyPayload)
		reg.sidMu.Lock()
		reg.realSID = rSID
		reg.decoySID = dSID
		reg.sidMu.Unlock()
		decoyPkt, err := packet.BuildDecoyPacket(heldRaw, decoyPayload, spec, 0)
		if err != nil {
			e.logger.Warn("control decoy-only BuildDecoyPacket failed", slog.Any("error", err))
			drop()
			return
		}
		if err := e.platform.raw.Send(decoyPkt, orig.DstIP); err != nil {
			e.logger.Warn("control decoy-only raw send failed", slog.Any("error", err))
		}
		drop()
		e.logger.Debug("control decoy-only injected",
			slog.Int("src_port", int(orig.SrcPort)),
			slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
			slog.String("drop_mode", spec.Name),
			slog.String("decoy_sni", chosenSNI),
			slog.Int("decoy_bytes", len(decoyPkt)),
		)
		return
	}

	var (
		decoyPayload []byte
		chosenSNI    string
		err          error
	)
	if len(reg.exactDecoyPayload) > 0 {
		decoyPayload = reg.exactDecoyPayload
		chosenSNI = reg.exactDecoySNI
	} else {
		decoyPayload, chosenSNI, err = e.gen.BuildMatched(reg.decoySNI, len(orig.Payload), spec.HexDecoy)
		if err != nil {
			e.logger.Warn("decoy payload generation failed; releasing real ClientHello", slog.Any("error", err))
			reg.decoySentOnce.Do(func() { close(reg.decoySentCh) })
			accept()
			return
		}
	}

	rSID, _ := decoy.ExtractClientHelloSessionID(orig.Payload)
	dSID, _ := decoy.ExtractClientHelloSessionID(decoyPayload)
	reg.sidMu.Lock()
	reg.realSID = rSID
	reg.decoySID = dSID
	reg.sidMu.Unlock()

	var ipIDDelta uint16
	if !spec.RTORetransmit {
		ipIDDelta = 1
		if e.cfg.IPIDDeltaRange > 0 {
			if d, derr := decoy.CryptoRandInt(e.cfg.IPIDDeltaRange); derr == nil {
				ipIDDelta = uint16(d + 1)
			}
		}
	}

	decoyPkt, err := packet.BuildDecoyPacket(heldRaw, decoyPayload, spec, ipIDDelta)
	if err != nil {
		e.logger.Warn("BuildDecoyPacket failed; releasing real ClientHello",
			slog.String("drop_mode", spec.Name),
			slog.Any("error", err),
		)
		reg.decoySentOnce.Do(func() { close(reg.decoySentCh) })
		accept()
		return
	}

	if err := e.platform.raw.Send(decoyPkt, orig.DstIP); err != nil {
		e.logger.Warn("raw socket Send(decoy) failed", slog.Any("error", err))
	}
	reg.decoySentOnce.Do(func() { close(reg.decoySentCh) })

	if spec.RTORetransmit {
		e.logger.Debug("decoy injected (rto/linux)",
			slog.Int("src_port", int(orig.SrcPort)),
			slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
			slog.String("drop_mode", spec.Name),
			slog.String("decoy_sni", chosenSNI),
			slog.Int("decoy_bytes", len(decoyPkt)),
		)
		// Drop the original ClientHello; Linux kernel TCP will retransmit on natural RTO (~200ms).
		drop()
		return
	}

	delayMs := e.computeDelayMs(spec)
	e.logger.Debug("decoy injected (linux)",
		slog.Int("src_port", int(orig.SrcPort)),
		slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
		slog.String("drop_mode", spec.Name),
		slog.String("decoy_sni", chosenSNI),
		slog.Int("decoy_bytes", len(decoyPkt)),
		slog.Int("delay_ms", delayMs),
	)

	if reg.tailSentCh != nil {
		waitT := time.NewTimer(500 * time.Millisecond)
		select {
		case <-reg.tailSentCh:
			waitT.Stop()
		case <-waitT.C:
		case <-ctx.Done():
			waitT.Stop()
			accept()
			return
		}
		gapT := time.NewTimer(15 * time.Millisecond)
		select {
		case <-gapT.C:
		case <-ctx.Done():
			gapT.Stop()
			accept()
			return
		}
	} else if delayMs > 0 {
		timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			accept()
			return
		}
	}

	accept()
}

// Close removes the firewall rule, closes NFQUEUE and raw sockets, and waits for handlers.
func (e *Engine) Close() error {
	var closeErr error
	e.stopOnce.Do(func() {
		close(e.stopCh)
		if e.platform.cancel != nil {
			e.platform.cancel()
		}
		e.platform.fw.Close()
		if e.platform.nf != nil {
			closeErr = e.platform.nf.Close()
		}
		if e.platform.raw != nil {
			_ = e.platform.raw.Close()
		}
		e.wg.Wait()
		e.logger.Info("Linux NFQUEUE spoof engine closed cleanly")
	})
	return closeErr
}
