package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"c2ray/internal/aether"
	"c2ray/internal/api"
	"c2ray/internal/auth"
	"c2ray/internal/config"
	"c2ray/internal/firefoxvpn"
	"c2ray/internal/health"
	"c2ray/internal/logger"
	"c2ray/internal/model"
	"c2ray/internal/psiphon"
	"c2ray/internal/scheduler"
	sniproxyspoof "c2ray/internal/snispoofproxy/spoof"
	"c2ray/internal/store"
	"c2ray/internal/tun"
	"c2ray/internal/version"
	"c2ray/internal/xray/process"
	"c2ray/internal/xray/updater"
	"c2ray/web"
)

func main() {
	cfg := config.Load()
	log := logger.New(cfg.LogLevel, cfg.LogJSON)

	if cfg.WaitPID > 0 {
		log.Info("waiting for previous c2ray instance to exit", "pid", cfg.WaitPID)
		tun.WaitForPIDExit(cfg.WaitPID, 12*time.Second)
	}

	if err := cfg.EnsureDirs(); err != nil {
		log.Error("failed to initialize data directories", "err", err)
		os.Exit(1)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		log.Error("failed to open database", "err", err, "path", cfg.DBPath())
		os.Exit(1)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Error("failed to close database", "err", err)
		}
	}()

	if err := st.Migrate(ctx); err != nil {
		log.Error("failed to run database migrations", "err", err)
		os.Exit(1)
	}

	settingsRepo := store.NewSettingsRepo(st)
	if err := settingsRepo.SeedDefaults(ctx); err != nil {
		log.Error("failed to seed default settings", "err", err)
		os.Exit(1)
	}

	authSvc := auth.NewService(store.NewAuthRepo(st))
	if err := authSvc.SeedFromEnv(ctx, cfg.InitPassword); err != nil {
		log.Error("failed to initialize password from env", "err", err)
		os.Exit(1)
	}
	if configured, err := authSvc.IsConfigured(ctx); err == nil && !configured {
		if tok := authSvc.SetupToken(); tok != "" {
			log.Warn("c2ray has no master password yet; setup from a public IP requires this one-time setup token", "setup_token", tok)
		}
	}

	hub := api.NewWSHub()
	trafficRepo := store.NewTrafficRepo(st)
	profileRepo := store.NewProfileRepo(st)
	subRepo := store.NewSubscriptionRepo(st)

	procMgr := process.NewManager(cfg.BinDir(), cfg.AssetsDir(), cfg.TmpDir(), 10085, log)
	procMgr.SetCallbacks(
		func(entry process.LogEntry) {
			hub.Broadcast("log", entry)
		},
		func(status process.StatusSnapshot) {
			hub.Broadcast("core_status", status)
		},
		func(sample process.TrafficSample) {
			hub.Broadcast("traffic", sample)
		},
		func(profileID int64, uplink, downlink int64) {
			day := time.Now().UTC().Format("2006-01-02")
			if err := trafficRepo.AddDaily(context.Background(), day, profileID, uplink, downlink); err != nil {
				log.Warn("failed to record daily traffic", "err", err)
			}
		},
	)

	procMgr.SetConnectionCallback(func(conn process.ConnectionEntry) {
		hub.Broadcast("connection", conn)
	})

	staticFS, err := web.DistFS()
	if err != nil {
		log.Error("failed to mount embedded web UI", "err", err)
		os.Exit(1)
	}

	srv := api.NewServer(st, authSvc, procMgr, hub, cfg, log, staticFS)
	shutdownCh := make(chan struct{})
	var shutdownOnce sync.Once
	srv.SetShutdownFunc(func() {
		shutdownOnce.Do(func() {
			close(shutdownCh)
		})
	})
	// Clean up any leftover TUN policy routes or SNI-spoof firewall rules from an unclean prior exit.
	_ = srv.TUNManager().Cleanup()
	sniproxyspoof.CleanupStaleFirewall()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	// Optional first-boot auto-bootstrap of Xray-core, Aether, and Geo files, plus auto-start.
	go func() {
		if cfg.AutoInstallXray && !procMgr.Status().Installed {
			log.Info("first-boot auto-install: downloading latest Xray-core...")
			procMgr.AppendLog("c2ray", "info", "first-boot auto-install: downloading latest Xray-core...")
			if info, err := updater.InstallCore(bgCtx, updater.InstallOptions{
				Version:   "latest",
				BinDir:    cfg.BinDir(),
				TmpDir:    cfg.TmpDir(),
				MirrorURL: cfg.MirrorURL,
				OnProgress: func(p updater.DownloadProgress) {
					hub.Broadcast("download_progress", p)
				},
			}); err != nil {
				log.Warn("first-boot xray install failed", "err", err)
				procMgr.AppendLog("c2ray", "warn", "first-boot xray install failed: "+err.Error())
			} else {
				log.Info("first-boot installed xray", "version", info.Version)
				procMgr.AppendLog("c2ray", "info", "first-boot installed xray v"+info.Version)
				hub.Broadcast("core_status", procMgr.Status())
			}
		}

		if cfg.AutoInstallAether && !srv.AetherManager().Status().Installed {
			log.Info("first-boot auto-install: downloading latest Aether...")
			procMgr.AppendLog("c2ray", "info", "first-boot auto-install: downloading latest Aether...")
			if info, err := aether.Install(bgCtx, updater.InstallOptions{
				Version:   "latest",
				BinDir:    cfg.BinDir(),
				TmpDir:    cfg.TmpDir(),
				MirrorURL: cfg.MirrorURL,
				OnProgress: func(p updater.DownloadProgress) {
					hub.Broadcast("download_progress", p)
				},
			}); err != nil {
				log.Warn("first-boot aether install failed", "err", err)
				procMgr.AppendLog("c2ray", "warn", "first-boot aether install failed: "+err.Error())
			} else {
				log.Info("first-boot installed aether", "version", info.Version)
				procMgr.AppendLog("c2ray", "info", "first-boot installed aether v"+info.Version)
				hub.Broadcast("aether_status", srv.AetherManager().Status())
			}
		}

		if cfg.AutoInstallPsiphon && !srv.PsiphonManager().Status().Installed {
			log.Info("first-boot auto-install: downloading latest Psiphon...")
			procMgr.AppendLog("c2ray", "info", "first-boot auto-install: downloading latest Psiphon...")
			if info, err := psiphon.Install(bgCtx, updater.InstallOptions{
				Version:   "latest",
				BinDir:    cfg.BinDir(),
				TmpDir:    cfg.TmpDir(),
				MirrorURL: cfg.MirrorURL,
				OnProgress: func(p updater.DownloadProgress) {
					hub.Broadcast("download_progress", p)
				},
			}); err != nil {
				log.Warn("first-boot psiphon install failed", "err", err)
				procMgr.AppendLog("c2ray", "warn", "first-boot psiphon install failed: "+err.Error())
			} else {
				log.Info("first-boot installed psiphon", "version", info.Version)
				procMgr.AppendLog("c2ray", "info", "first-boot installed psiphon ("+info.Version+")")
				hub.Broadcast("psiphon_status", srv.PsiphonManager().Status())
			}
		}

		if cfg.AutoInstallFirefoxVPN && !srv.FirefoxVPNManager().Status().Installed {
			log.Info("first-boot auto-install: downloading latest Firefox VPN core...")
			procMgr.AppendLog("c2ray", "info", "first-boot auto-install: downloading latest Firefox VPN core...")
			if info, err := firefoxvpn.Install(bgCtx, updater.InstallOptions{
				Version:   "latest",
				BinDir:    cfg.BinDir(),
				TmpDir:    cfg.TmpDir(),
				MirrorURL: cfg.MirrorURL,
				OnProgress: func(p updater.DownloadProgress) {
					hub.Broadcast("download_progress", p)
				},
			}); err != nil {
				log.Warn("first-boot firefoxvpn install failed", "err", err)
				procMgr.AppendLog("c2ray", "warn", "first-boot firefoxvpn install failed: "+err.Error())
			} else {
				log.Info("first-boot installed firefoxvpn", "version", info.Version)
				procMgr.AppendLog("c2ray", "info", "first-boot installed firefoxvpn ("+info.Version+")")
				hub.Broadcast("firefoxvpn_status", srv.FirefoxVPNManager().Status())
			}
		}

		if cfg.AutoInstallXray || cfg.AutoInstallAether {
			geo := updater.GetGeoStatus(cfg.AssetsDir())
			if !geo.GeoIP.Exists || !geo.GeoSite.Exists {
				if appCfg, err := settingsRepo.GetAll(bgCtx); err == nil {
					log.Info("first-boot auto-install: downloading geoip.dat and geosite.dat...")
					procMgr.AppendLog("c2ray", "info", "first-boot auto-install: downloading geoip.dat and geosite.dat...")
					if _, err := updater.UpdateGeoFilesWithProgress(bgCtx, appCfg.Geo, cfg.AssetsDir(), cfg.TmpDir(), nil, cfg.MirrorURL, func(p updater.DownloadProgress) {
						hub.Broadcast("download_progress", p)
					}); err != nil {
						log.Warn("first-boot geo download failed", "err", err)
						procMgr.AppendLog("c2ray", "warn", "first-boot geo download failed: "+err.Error())
					} else {
						log.Info("first-boot geoip/geosite downloaded")
						procMgr.AppendLog("c2ray", "info", "first-boot geoip/geosite downloaded")
					}
				}
			}
		}

		if cfg.AutoInstallWinDivert && srv.SNISpoofProxy() != nil {
			caps := srv.SNISpoofProxy().Capabilities()
			if caps.CanInstallDriver {
				log.Info("first-boot auto-install: downloading WinDivert 2.2.2...")
				procMgr.AppendLog("snispoof", "info", "first-boot auto-install: downloading WinDivert 2.2.2...")
				if _, err := srv.SNISpoofProxy().InstallDriver(bgCtx); err != nil {
					log.Warn("first-boot WinDivert install failed", "err", err)
					procMgr.AppendLog("snispoof", "warn", "first-boot WinDivert install failed: "+err.Error())
				}
			}
		}

		if cfg.AutoStartCore {
			if err := srv.StartActiveIfReady(bgCtx); err != nil {
				procMgr.AppendLog("c2ray", "warn", "auto-start active profile failed: "+err.Error())
			}
		}
	}()

	monitor := health.NewMonitor(health.Dependencies{
		GetSettings:   settingsRepo.GetAll,
		IsRunning:     func() bool { return procMgr.Status().Running || srv.HysteriaManager().Status().Running || srv.PsiphonManager().Status().Running },
		ActiveProfile: profileRepo.GetActive,
		ListProfiles:  func(c context.Context) ([]model.Profile, error) { return profileRepo.List(c, store.ProfileFilter{}) },
		SwitchProfile: srv.ActivateProfileByID,
		OnFailover:    func(ev health.FailoverEvent) { hub.Broadcast("failover", ev) },
		OnLog:         func(level, msg string) { procMgr.AppendLog("c2ray", level, msg) },
	})
	go monitor.Run(bgCtx)

	cleanupTmp := func() {
		entries, err := os.ReadDir(cfg.TmpDir())
		if err != nil {
			return
		}
		cutoff := time.Now().Add(-1 * time.Hour)
		for _, e := range entries {
			if e.IsDir() || e.Name() == "config.json" {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, "test-") || strings.HasPrefix(name, "batch-test-") ||
				strings.HasPrefix(name, "hysteria-test-") ||
				strings.HasPrefix(name, "upload-") || strings.HasSuffix(name, ".part") {
				if info, statErr := e.Info(); statErr == nil && info.ModTime().Before(cutoff) {
					_ = os.Remove(filepath.Join(cfg.TmpDir(), name))
				}
			}
		}
	}
	cleanupTmp()
	_, _ = trafficRepo.PruneOlderThan(ctx, 90)

	sched := scheduler.New(scheduler.Dependencies{
		GetSettings:         settingsRepo.GetAll,
		ListSubscriptions:   subRepo.List,
		RefreshSubscription: srv.RefreshSubscriptionByID,
		GetGeoStatus:        func() updater.GeoStatus { return updater.GetGeoStatus(cfg.AssetsDir()) },
		UpdateGeo: func(c context.Context) error {
			s, err := settingsRepo.GetAll(c)
			if err != nil {
				return err
			}
			client := updater.HTTPClient(procMgr.Status().Running || srv.HysteriaManager().Status().Running || srv.PsiphonManager().Status().Running, s.Inbounds.SocksPort, 3*time.Minute)
			_, err = updater.UpdateGeoFilesWithProgress(c, s.Geo, cfg.AssetsDir(), cfg.TmpDir(), client, cfg.MirrorURL, func(p updater.DownloadProgress) {
				hub.Broadcast("download_progress", p)
			})
			return err
		},
		OnMaintenance: func(c context.Context) {
			cleanupTmp()
			_, _ = trafficRepo.PruneOlderThan(c, 90)
		},
		OnLog: func(level, msg string) { procMgr.AppendLog("c2ray", level, msg) },
	})
	go sched.Run(bgCtx)

	ver := version.Current()
	procMgr.AppendLog("c2ray", "info", fmt.Sprintf("c2ray v%s (%s/%s) started on %s (data: %s)", ver.Version, ver.OS, ver.Arch, cfg.ListenAddr, cfg.DataDir))
	log.Info("c2ray server starting",
		"version", ver.Version,
		"os", ver.OS,
		"arch", ver.Arch,
		"listen", cfg.ListenAddr,
		"data_dir", cfg.DataDir,
		"dev_mode", cfg.DevMode,
	)

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	gracefulExit := func(reason string) {
		log.Info(reason)
		bgCancel()
		_ = procMgr.Stop()
		_ = srv.AetherManager().Stop()
		_ = srv.PsiphonManager().Stop()
		_ = srv.HysteriaManager().Stop()
		_ = srv.DNSTunnelManager().Stop()
		_ = srv.FirefoxVPNManager().Stop()
		if srv.SNISpoofProxy() != nil {
			srv.SNISpoofProxy().Shutdown()
		}
		_ = srv.TUNManager().Cleanup()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Error("graceful shutdown failed", "err", err)
			os.Exit(1)
		}
	}

	select {
	case err := <-errCh:
		if err != nil {
			log.Error("http server error", "err", err)
			os.Exit(1)
		}
	case <-sigCtx.Done():
		gracefulExit("shutdown signal received")
	case <-shutdownCh:
		gracefulExit("self-elevation restart requested")
	}

	log.Info("c2ray stopped cleanly")
}
