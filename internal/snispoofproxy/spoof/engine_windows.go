//go:build windows

package spoof

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sys/windows"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
)

type platformEngine struct {
	handle *wdHandle
	filter string
}

// NewEngine opens a WinDivert handle and starts the ClientHello interception loop.
func NewEngine(
	ctx context.Context,
	ports []uint16,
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
	filter := BuildClientHelloFilter(ports)
	h, err := openWinDivert(opts.DriverDir, filter, wdLayerNetwork, 0, wdFlagDefault)
	if err != nil {
		return nil, fmt.Errorf("WinDivert Open(%q) failed: %w (ensure Administrator privileges and WinDivert driver installed)", filter, err)
	}

	e := &Engine{
		platform: platformEngine{handle: h, filter: filter},
		cfg:      cfg,
		opts:     opts,
		dryRun:   dryRun,
		gen:      gen,
		logger:   logger,
		flows:    make(map[uint16]*flowRegistration),
		stopCh:   make(chan struct{}),
	}
	e.activeSpec.Store(initialSpec)

	logger.Info("WinDivert spoof engine opened",
		slog.String("filter", filter),
		slog.String("drop_mode", initialSpec.Name),
		slog.String("payload_mode", cfg.PayloadMode),
		slog.Bool("dry_run", dryRun),
	)

	go func() {
		select {
		case <-ctx.Done():
			_ = e.Close()
		case <-e.stopCh:
		}
	}()

	e.wg.Add(1)
	go e.recvLoop(ctx)

	return e, nil
}

func (e *Engine) recvLoop(ctx context.Context) {
	defer e.wg.Done()

	buf := make([]byte, wdMTUMax)
	var addr wdAddress

	for {
		n, err := e.platform.handle.Recv(buf, &addr)
		if err != nil {
			if isWinDivertStopErr(err) || ctx.Err() != nil {
				return
			}
			e.logger.Error("WinDivert Recv failed", slog.Any("error", err))
			return
		}
		if n == 0 {
			continue
		}

		raw := make([]byte, n)
		copy(raw, buf[:n])
		pktAddr := addr

		parsed, perr := packet.ParsePacket(raw)
		if perr != nil {
			_ = e.sendRaw(raw, &pktAddr)
			continue
		}

		reg, owned := e.lookupFlow(parsed.SrcPort)
		if !owned {
			_ = e.sendRaw(raw, &pktAddr)
			continue
		}

		reg.outCount.Add(1)
		claimed := false
		reg.claimOnce.Do(func() {
			claimed = true
			reg.firstSeq.Store(parsed.Seq)
		})
		if !claimed {
			_ = e.sendRaw(raw, &pktAddr)
			if reg.rtoMode && parsed.Seq == reg.firstSeq.Load() {
				reg.doneOnce.Do(func() { close(reg.doneCh) })
			}
			continue
		}

		spec := e.ActiveSpec()
		if reg.dropOverride != nil {
			spec = *reg.dropOverride
		}
		reg.rtoMode = spec.RTORetransmit

		if e.dryRun {
			e.logger.Info("dry-run: WinDivert intercepted ClientHello (no decoy injected)",
				slog.Int("src_port", int(parsed.SrcPort)),
				slog.String("dst_ip", parsed.DstIP.String()),
				slog.Int("dst_port", int(parsed.DstPort)),
				slog.Uint64("seq", uint64(parsed.Seq)),
				slog.Uint64("ack", uint64(parsed.Ack)),
				slog.Int("ttl", int(parsed.IPTTL)),
				slog.Bool("has_ts", parsed.Options.HasTimestamp),
				slog.Uint64("tsval", uint64(parsed.Options.TSval)),
				slog.String("would_use_drop", spec.Name),
			)
			_ = e.sendRaw(raw, &pktAddr)
			reg.doneOnce.Do(func() { close(reg.doneCh) })
			continue
		}

		e.wg.Add(1)
		go func(heldRaw []byte, heldAddr wdAddress, orig *packet.ParsedPacket, sp packet.DropSpec, r *flowRegistration) {
			defer e.wg.Done()
			defer func() {
				if !r.rtoMode {
					r.doneOnce.Do(func() { close(r.doneCh) })
				}
			}()
			e.handleFirstClientHello(ctx, heldRaw, heldAddr, orig, sp, r)
		}(raw, pktAddr, parsed, spec, reg)
	}
}

func (e *Engine) handleFirstClientHello(
	ctx context.Context,
	heldRaw []byte,
	heldAddr wdAddress,
	orig *packet.ParsedPacket,
	spec packet.DropSpec,
	reg *flowRegistration,
) {
	if spec.Kind == packet.DropControlReinject {
		if err := e.recalcAndSend(heldRaw, &heldAddr); err != nil && ctx.Err() == nil {
			e.logger.Warn("control reinject failed", slog.Any("error", err))
		}
		return
	}

	if spec.Kind == packet.DropControlDecoyOnly {
		decoyPayload, chosenSNI, err := e.gen.BuildMatched(reg.decoySNI, len(orig.Payload), spec.HexDecoy)
		if err != nil {
			e.logger.Warn("control decoy-only payload generation failed", slog.Any("error", err))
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
			return
		}
		decoyAddr := heldAddr
		markChecksumsValid(&decoyAddr, false)
		if err := e.sendRaw(decoyPkt, &decoyAddr); err != nil {
			e.logger.Warn("control decoy-only WinDivert Send failed", slog.Any("error", err))
		}
		e.logger.Debug("control decoy-only injected",
			slog.Int("src_port", int(orig.SrcPort)),
			slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
			slog.String("drop_mode", spec.Name),
			slog.String("decoy_sni", chosenSNI),
			slog.Int("decoy_bytes", len(decoyPkt)),
			slog.Int("real_bytes", len(heldRaw)),
			slog.Int("ttl", int(decoyPkt[8])),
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
			_ = e.recalcAndSend(heldRaw, &heldAddr)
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
		_ = e.recalcAndSend(heldRaw, &heldAddr)
		return
	}

	decoyAddr := heldAddr
	markChecksumsValid(&decoyAddr, false)
	if err := e.sendRaw(decoyPkt, &decoyAddr); err != nil {
		e.logger.Warn("WinDivert Send(decoy) failed", slog.Any("error", err))
	}
	reg.decoySentOnce.Do(func() { close(reg.decoySentCh) })

	ihl := int(decoyPkt[0]&0x0f) * 4
	tcpHdrLen := int(decoyPkt[ihl+12]>>4) * 4
	decoyIPID := uint16(decoyPkt[4])<<8 | uint16(decoyPkt[5])

	if spec.RTORetransmit {
		e.logger.Debug("decoy injected (rto)",
			slog.Int("src_port", int(orig.SrcPort)),
			slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
			slog.String("drop_mode", spec.Name),
			slog.String("decoy_sni", chosenSNI),
			slog.Int("decoy_bytes", len(decoyPkt)),
			slog.Int("real_bytes", len(heldRaw)),
			slog.Int("ihl", ihl),
			slog.Int("tcp_hdr", tcpHdrLen),
			slog.Int("ttl", int(decoyPkt[8])),
			slog.Int("ip_id", int(decoyIPID)),
			slog.Uint64("seq", uint64(orig.Seq)),
			slog.Uint64("ack", uint64(orig.Ack)),
		)
		return
	}

	delayMs := e.computeDelayMs(spec)
	e.logger.Debug("decoy injected",
		slog.Int("src_port", int(orig.SrcPort)),
		slog.String("dst", fmt.Sprintf("%s:%d", orig.DstIP.String(), orig.DstPort)),
		slog.String("drop_mode", spec.Name),
		slog.String("decoy_sni", chosenSNI),
		slog.Int("decoy_bytes", len(decoyPkt)),
		slog.Int("real_bytes", len(heldRaw)),
		slog.Int("ihl", ihl),
		slog.Int("tcp_hdr", tcpHdrLen),
		slog.Int("ttl", int(decoyPkt[8])),
		slog.Int("ip_id", int(decoyIPID)),
		slog.Uint64("seq", uint64(orig.Seq)),
		slog.Uint64("ack", uint64(orig.Ack)),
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
			return
		}
		gapT := time.NewTimer(15 * time.Millisecond)
		select {
		case <-gapT.C:
		case <-ctx.Done():
			gapT.Stop()
			return
		}
	} else if delayMs > 0 {
		timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}

	if err := e.recalcAndSend(heldRaw, &heldAddr); err != nil && ctx.Err() == nil {
		e.logger.Warn("WinDivert Send(real ClientHello) failed", slog.Any("error", err))
	}
}

func (e *Engine) recalcAndSend(raw []byte, addr *wdAddress) error {
	_ = packet.RecalcChecksums(raw)
	markChecksumsValid(addr, false)
	return e.sendRaw(raw, addr)
}

func (e *Engine) sendRaw(raw []byte, addr *wdAddress) error {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	_, err := e.platform.handle.Send(raw, addr)
	return err
}

// Close shuts down the WinDivert handle, unblocks Recv via CancelIoEx, and waits for goroutines.
func (e *Engine) Close() error {
	var closeErr error
	e.stopOnce.Do(func() {
		close(e.stopCh)
		_ = e.platform.handle.Shutdown(wdShutdownBoth)
		_ = windows.CancelIoEx(e.platform.handle.h, nil)
		e.wg.Wait()
		closeErr = e.platform.handle.Close()
		e.logger.Info("WinDivert handle closed cleanly")
	})
	return closeErr
}
