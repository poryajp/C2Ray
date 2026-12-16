package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"c2ray/internal/snispoofproxy/config"
	"c2ray/internal/snispoofproxy/decoy"
	"c2ray/internal/snispoofproxy/packet"
	"c2ray/internal/snispoofproxy/relay"
	"c2ray/internal/snispoofproxy/route"
	"c2ray/internal/tun"
)

// Injector abstracts WinDivert flow registration for testing without Administrator privileges.
type Injector interface {
	RegisterFlow(localPort uint16, override *packet.DropSpec, decoySNI string) <-chan struct{}
	UnregisterFlow(localPort uint16)
	ActiveSpec() packet.DropSpec
}

// D222Injector is optionally implemented by Engine to support Decoy222 exact-length split coordination.
type D222Injector interface {
	RegisterFlowD222(localPort uint16, override *packet.DropSpec, decoySNI string, exactDecoyPayload []byte, tailSentCh <-chan struct{}) (decoySentCh <-chan struct{}, doneCh <-chan struct{})
}

// StrategySelector abstracts per-connection adaptive strategy rotation and settle jitter.
type StrategySelector interface {
	Pick() (packet.DropSpec, int)
	RecordOutcome(name string, ok bool)
}

// ServerStats holds live atomic telemetry counters for a running Server.
type ServerStats struct {
	ActiveConns  int64 `json:"active_conns"`
	TotalConns   int64 `json:"total_conns"`
	SuccessConns int64 `json:"success_conns"`
	ErrorConns   int64 `json:"error_conns"`
	BytesUp      int64 `json:"bytes_up"`
	BytesDown    int64 `json:"bytes_down"`
}

// Server is a transparent TCP proxy that reads the initial ClientHello, resolves the
// real IPv4 destination, registers the outbound socket with the WinDivert Injector,
// sends the ClientHello (splitting at <=1000B if larger so decoy injection precedes
// any trailing segment), and relays the rest of the connection at native TCP speed.
type Server struct {
	cfg          config.Config
	resolver     *route.Resolver
	injector     Injector
	rotator      StrategySelector
	bypassInfoFn func() tun.BypassInfo
	logger       *slog.Logger

	sniMu   sync.RWMutex
	sniPool []string

	activeConns  atomic.Int64
	totalConns   atomic.Int64
	successConns atomic.Int64
	errorConns   atomic.Int64
	bytesUp      atomic.Int64
	bytesDown    atomic.Int64

	mu       sync.Mutex
	ln       net.Listener
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopping atomic.Bool
}

// Stats returns a point-in-time snapshot of connection and byte counters.
func (s *Server) Stats() ServerStats {
	return ServerStats{
		ActiveConns:  s.activeConns.Load(),
		TotalConns:   s.totalConns.Load(),
		SuccessConns: s.successConns.Load(),
		ErrorConns:   s.errorConns.Load(),
		BytesUp:      s.bytesUp.Load(),
		BytesDown:    s.bytesDown.Load(),
	}
}

// NewServer creates a new transparent TCP Server.
func NewServer(cfg config.Config, resolver *route.Resolver, injector Injector, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	poolCopy := append([]string(nil), cfg.Spoof.SNIPool...)
	return &Server{
		cfg:      cfg,
		resolver: resolver,
		injector: injector,
		logger:   logger,
		sniPool:  poolCopy,
		conns:    make(map[net.Conn]struct{}),
	}
}

// SetRotator attaches a per-connection adaptive StrategySelector (Method F).
func (s *Server) SetRotator(sel StrategySelector) {
	s.rotator = sel
}

// SetBypassInfoProvider registers a callback returning active TUN bypass parameters.
func (s *Server) SetBypassInfoProvider(fn func() tun.BypassInfo) {
	s.bypassInfoFn = fn
}

// SetSNIPool atomically replaces the decoy SNI pool used for subsequent connections.
func (s *Server) SetSNIPool(pool []string) {
	s.sniMu.Lock()
	s.sniPool = append([]string(nil), pool...)
	s.sniMu.Unlock()
}

func (s *Server) pickDecoySNI() string {
	s.sniMu.RLock()
	pool := s.sniPool
	s.sniMu.RUnlock()
	if len(pool) == 0 {
		return "www.speedtest.net"
	}
	if len(pool) == 1 {
		return pool[0]
	}
	if idx, err := decoy.CryptoRandInt(len(pool)); err == nil {
		return pool[idx]
	}
	return pool[0]
}

func (s *Server) pickPayloadMode(spec packet.DropSpec) string {
	if spec.HexDecoy {
		return "hex"
	}
	if len(s.cfg.Spoof.PayloadPool) > 0 {
		if len(s.cfg.Spoof.PayloadPool) == 1 {
			return s.cfg.Spoof.PayloadPool[0]
		}
		if idx, err := decoy.CryptoRandInt(len(s.cfg.Spoof.PayloadPool)); err == nil {
			return s.cfg.Spoof.PayloadPool[idx]
		}
		return s.cfg.Spoof.PayloadPool[0]
	}
	return s.cfg.Spoof.PayloadMode
}

// Serve binds cfg.Listen and serves incoming connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.Listen, err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves on an already-bound net.Listener.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	s.logger.Info("sni-spoof listening",
		slog.String("listen", ln.Addr().String()),
		slog.String("drop_mode", s.cfg.Spoof.DropMode),
		slog.String("payload_mode", s.cfg.Spoof.PayloadMode),
		slog.Bool("dns_enabled", s.cfg.DNS.Enabled),
		slog.String("fallback", s.cfg.Fallback),
		slog.Bool("dry_run", s.cfg.DryRun),
	)

	shutdownDone := make(chan struct{})
	defer close(shutdownDone)

	go func() {
		select {
		case <-ctx.Done():
			s.Shutdown()
		case <-shutdownDone:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.stopping.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.Shutdown()
				return nil
			}
			s.logger.Error("accept failed", slog.Any("error", err))
			s.Shutdown()
			return fmt.Errorf("accept: %w", err)
		}

		if !s.trackConn(conn) {
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.untrackConn(c)
				_ = c.Close()
			}()
			s.handleConnection(ctx, c)
		}(conn)
	}
}

// Shutdown stops accepting connections, closes all active sockets, waits for handlers, and logs "clean exit".
func (s *Server) Shutdown() {
	s.stopOnce.Do(func() {
		s.stopping.Store(true)
		s.mu.Lock()
		if s.ln != nil {
			_ = s.ln.Close()
		}
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()

		s.wg.Wait()
		s.logger.Info("clean exit")
	})
}

// Addr returns the listener's bound address, or nil if not yet listening.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping.Load() {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) handleConnection(ctx context.Context, clientConn net.Conn) {
	start := time.Now()
	s.activeConns.Add(1)
	s.totalConns.Add(1)
	remoteAddr := clientConn.RemoteAddr().String()
	var sni, dest, source, chosenMode, chosenPayloadMode, chosenDecoySNI string
	var chosenSettleMs int
	var sniSplitUsed bool
	var relayStats relay.Stats
	var connErr error

	defer func() {
		s.activeConns.Add(-1)
		s.bytesUp.Add(relayStats.ClientToUpstream)
		s.bytesDown.Add(relayStats.UpstreamToClient)
		if r := recover(); r != nil {
			connErr = fmt.Errorf("panic recovered: %v", r)
		}
		latMs := time.Since(start).Milliseconds()
		if connErr != nil {
			s.errorConns.Add(1)
			s.logger.Error("connection finished with error",
				slog.String("remote_addr", remoteAddr),
				slog.String("sni", sni),
				slog.String("destination", dest),
				slog.String("resolve_source", source),
				slog.String("drop_mode", chosenMode),
				slog.String("decoy_sni", chosenDecoySNI),
				slog.String("payload_mode", chosenPayloadMode),
				slog.Int("settle_ms", chosenSettleMs),
				slog.Bool("sni_split", sniSplitUsed),
				slog.Int64("bytes_up", relayStats.ClientToUpstream),
				slog.Int64("bytes_down", relayStats.UpstreamToClient),
				slog.Int64("latency_ms", latMs),
				slog.String("error", connErr.Error()),
			)
			return
		}
		s.successConns.Add(1)
		s.logger.Debug("connection finished",
			slog.String("remote_addr", remoteAddr),
			slog.String("sni", sni),
			slog.String("destination", dest),
			slog.String("resolve_source", source),
			slog.String("drop_mode", chosenMode),
			slog.String("decoy_sni", chosenDecoySNI),
			slog.String("payload_mode", chosenPayloadMode),
			slog.Int("settle_ms", chosenSettleMs),
			slog.Bool("sni_split", sniSplitUsed),
			slog.Int64("bytes_up", relayStats.ClientToUpstream),
			slog.Int64("bytes_down", relayStats.UpstreamToClient),
			slog.Int64("latency_ms", latMs),
		)
	}()

	_ = clientConn.SetReadDeadline(time.Now().Add(s.cfg.Timeout()))
	chRes, rerr := decoy.ReadClientHello(clientConn)
	_ = clientConn.SetReadDeadline(time.Time{})

	if rerr != nil && len(chRes.RawRead) == 0 {
		if !s.stopping.Load() && !errors.Is(rerr, io.EOF) {
			connErr = fmt.Errorf("read ClientHello: %w", rerr)
		}
		return
	}

	if chRes.IsClientHello && rerr == nil {
		sniInfo, perr := decoy.ParseClientHelloSNI(chRes.Canonical)
		if perr == nil {
			sni = sniInfo.Hostname

			res, resErr := s.resolver.Resolve(ctx, sni)
			if resErr != nil {
				connErr = resErr
				return
			}
			dest = res.Address
			source = res.Source

			upstreamConn, baseMark, derr := s.dialUpstream(ctx, dest)
			if derr != nil {
				connErr = derr
				return
			}
			defer func() {
				s.untrackConn(upstreamConn)
				_ = upstreamConn.Close()
			}()

			var doneCh <-chan struct{}
			var localPort uint16
			if ta, ok := upstreamConn.LocalAddr().(*net.TCPAddr); ok {
				localPort = uint16(ta.Port)
			}
			var activeSpec packet.DropSpec
			var specOverride *packet.DropSpec
			rotatorSettle := -1
			if s.rotator != nil {
				picked, pickedSettle := s.rotator.Pick()
				activeSpec = picked
				rotatorSettle = pickedSettle
				spCopy := picked
				specOverride = &spCopy
			} else if s.injector != nil {
				activeSpec = s.injector.ActiveSpec()
			}
			chosenMode = activeSpec.Name

			if s.injector != nil {
				_ = setConnMark(upstreamConn, baseMark|SpoofMarkBit)
				defer func() {
					_ = setConnMark(upstreamConn, baseMark)
				}()
			}

			wroteSpecial := false
			if s.injector != nil && activeSpec.Decoy222 && localPort != 0 {
				if d222Inj, ok := s.injector.(D222Injector); ok {
					decoySNI := s.pickDecoySNI()
					pm := s.pickPayloadMode(activeSpec)
					chosenPayloadMode = pm
					if rec1, decoyPayload, rec2, chosenSNI, didSNISplit, derr := decoy.BuildDecoy222PlanOpts(chRes.Canonical, decoySNI, s.cfg.Spoof.HexPayload, pm, s.cfg.Spoof.D222SplitMode); derr == nil {
						chosenDecoySNI = chosenSNI
						sniSplitUsed = didSNISplit
						var tailSentCh chan struct{}
						if !activeSpec.RTORetransmit {
							tailSentCh = make(chan struct{})
						}
						var decoySentCh <-chan struct{}
						decoySentCh, doneCh = d222Inj.RegisterFlowD222(localPort, specOverride, chosenSNI, decoyPayload, tailSentCh)
						defer s.injector.UnregisterFlow(localPort)

						if err := writeAll(upstreamConn, rec1); err != nil {
							if tailSentCh != nil {
								close(tailSentCh)
							}
							if s.rotator != nil {
								s.rotator.RecordOutcome(activeSpec.Name, false)
							}
							connErr = fmt.Errorf("write d222 rec1: %w", err)
							return
						}
						tDecoy := time.NewTimer(200 * time.Millisecond)
						select {
						case <-decoySentCh:
							tDecoy.Stop()
						case <-tDecoy.C:
						case <-ctx.Done():
							tDecoy.Stop()
							if tailSentCh != nil {
								close(tailSentCh)
							}
							return
						}

						settleMs := 140
						if activeSpec.HasDelayOverride || activeSpec.DelayOverrideMs > 0 {
							settleMs = activeSpec.DelayOverrideMs
						} else if rotatorSettle >= 0 {
							settleMs = rotatorSettle
						} else if s.cfg.Spoof.SettleMaxMs >= s.cfg.Spoof.SettleMinMs && (s.cfg.Spoof.SettleMinMs > 0 || s.cfg.Spoof.SettleMaxMs > 0) {
							settleMs = s.cfg.Spoof.SettleMinMs
							if s.cfg.Spoof.SettleMaxMs > s.cfg.Spoof.SettleMinMs {
								if d, rerr := decoy.CryptoRandInt(s.cfg.Spoof.SettleMaxMs - s.cfg.Spoof.SettleMinMs + 1); rerr == nil {
									settleMs += d
								}
							}
						}
						chosenSettleMs = settleMs
						if settleMs > 0 {
							tSettle := time.NewTimer(time.Duration(settleMs) * time.Millisecond)
							select {
							case <-tSettle.C:
							case <-ctx.Done():
								tSettle.Stop()
								if tailSentCh != nil {
									close(tailSentCh)
								}
								return
							}
						}

						if err := writeAll(upstreamConn, rec2); err != nil {
							if tailSentCh != nil {
								close(tailSentCh)
							}
							if s.rotator != nil {
								s.rotator.RecordOutcome(activeSpec.Name, false)
							}
							connErr = fmt.Errorf("write d222 rec2: %w", err)
							return
						}
						if tailSentCh != nil {
							close(tailSentCh)
						}
						if doneCh != nil {
							waitDone := 250 * time.Millisecond
							if activeSpec.RTORetransmit {
								waitDone = 600 * time.Millisecond
							}
							tDone := time.NewTimer(waitDone)
							select {
							case <-doneCh:
								tDone.Stop()
							case <-tDone.C:
							case <-ctx.Done():
								tDone.Stop()
								return
							}
						}
						wroteSpecial = true
					}
				}
			}

			if !wroteSpecial {
				fragReal := false
				if s.injector != nil {
					fragReal = activeSpec.FragReal
					if localPort != 0 {
						doneCh = s.injector.RegisterFlow(localPort, specOverride, s.pickDecoySNI())
						defer s.injector.UnregisterFlow(localPort)
					}
				}

				if fragReal {
					if rec1, rec2, ferr := decoy.FragmentClientHello2(chRes.Canonical); ferr == nil {
						if err := writeAll(upstreamConn, rec1); err != nil {
							connErr = fmt.Errorf("write hybrid record 1: %w", err)
							return
						}
						if doneCh != nil {
							timer := time.NewTimer(200 * time.Millisecond)
							select {
							case <-doneCh:
								timer.Stop()
							case <-timer.C:
							case <-ctx.Done():
								timer.Stop()
								return
							}
						}
						if err := writeAll(upstreamConn, rec2); err != nil {
							connErr = fmt.Errorf("write hybrid record 2: %w", err)
							return
						}
						wroteSpecial = true
					}
				}
			}

			if !wroteSpecial {
				// Anti-race 1st-chunk write: keep initial segment <= 1000 bytes so Chrome/uTLS
				// 1960B ClientHellos fit in a single TCP segment for WinDivert interception,
				// then wait for decoy+first-segment release before writing the rest.
				firstLen := len(chRes.RawRead)
				if firstLen > 1000 {
					firstLen = 1000
				}
				if err := writeAll(upstreamConn, chRes.RawRead[:firstLen]); err != nil {
					connErr = fmt.Errorf("write ClientHello head: %w", err)
					return
				}
				if doneCh != nil {
					waitTimeout := 200 * time.Millisecond
					if activeSpec.RTORetransmit {
						waitTimeout = 600 * time.Millisecond
					}
					timer := time.NewTimer(waitTimeout)
					select {
					case <-doneCh:
						timer.Stop()
					case <-timer.C:
					case <-ctx.Done():
						timer.Stop()
						return
					}
				}
				if firstLen < len(chRes.RawRead) {
					if err := writeAll(upstreamConn, chRes.RawRead[firstLen:]); err != nil {
						connErr = fmt.Errorf("write ClientHello tail: %w", err)
						return
					}
				}
			}
			if len(chRes.Leftover) > 0 {
				if err := writeAll(upstreamConn, chRes.Leftover); err != nil {
					connErr = fmt.Errorf("write leftover bytes: %w", err)
					return
				}
			}
			if s.injector != nil {
				_ = setConnMark(upstreamConn, baseMark)
			}

			var relErr error
			relayStats, relErr = relay.Relay(ctx, clientConn, upstreamConn)
			if s.rotator != nil && !s.stopping.Load() {
				// Report Stage-1/Stage-2 health: passing >64KB clears Stage-2 quota;
				// zero bytes or error under 64KB indicates a DPI reset or Stage-2 stall.
				healthy := relayStats.UpstreamToClient >= 65536 || (relErr == nil && relayStats.UpstreamToClient > 0)
				s.rotator.RecordOutcome(activeSpec.Name, healthy)
			}
			if relErr != nil && !s.stopping.Load() {
				connErr = relErr
			}
			return
		}

		s.logger.Warn("ClientHello without parseable SNI; forwarding raw to fallback",
			slog.String("remote_addr", remoteAddr),
			slog.Any("error", perr),
		)
	} else {
		s.logger.Warn("non-ClientHello stream; forwarding raw to fallback",
			slog.String("remote_addr", remoteAddr),
			slog.Any("read_error", rerr),
		)
	}

	fbAddr, fbErr := s.resolver.Fallback(ctx)
	if fbErr != nil {
		connErr = fbErr
		return
	}
	dest = fbAddr
	source = "fallback"

	upstreamConn, _, derr := s.dialUpstream(ctx, fbAddr)
	if derr != nil {
		connErr = derr
		return
	}
	defer func() {
		s.untrackConn(upstreamConn)
		_ = upstreamConn.Close()
	}()

	if len(chRes.RawRead) > 0 {
		if err := writeAll(upstreamConn, chRes.RawRead); err != nil {
			connErr = fmt.Errorf("write raw fallback: %w", err)
			return
		}
	}
	if len(chRes.Leftover) > 0 {
		if err := writeAll(upstreamConn, chRes.Leftover); err != nil {
			connErr = fmt.Errorf("write leftover fallback: %w", err)
			return
		}
	}

	if _, relErr := relay.Relay(ctx, clientConn, upstreamConn); relErr != nil && !s.stopping.Load() {
		connErr = relErr
	}
}

func (s *Server) dialUpstream(ctx context.Context, addr string) (net.Conn, int, error) {
	var baseMark int
	var conn net.Conn
	var err error
	if s.bypassInfoFn != nil {
		info := s.bypassInfoFn()
		if info.Active {
			baseMark = info.SOMark
			// Force direct physical interface / SO_MARK rather than recursive SOCKS5 bypass.
			info.SOCKSPort = 0
			info.ResolveSOCKSPort = 0
			conn, _, err = tun.DialBypassTCP(ctx, addr, s.cfg.Timeout(), info, nil)
		}
	}
	if conn == nil && err == nil {
		dialer := net.Dialer{Timeout: s.cfg.Timeout()}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("dial %s: %w", addr, err)
	}
	if !s.trackConn(conn) {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("server shutting down")
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, baseMark, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
