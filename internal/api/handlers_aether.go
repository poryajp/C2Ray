package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"c2ray/internal/aether"
	"c2ray/internal/model"
	"c2ray/internal/xray/updater"
)

func (s *Server) handleAetherStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"aether":   s.aether.Status(),
		"keys":     aether.ListKeys(s.cfg.AetherDir()),
		"scanning": s.aetherScanner.Running(),
	})
}

func (s *Server) handleAetherReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := aether.ListReleases(r.Context(), client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

func (s *Server) handleAetherInstall(w http.ResponseWriter, r *http.Request) {
	var body installCoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	wasAetherRunning := s.aether.Status().Running
	wasPsiphonRunning := s.psiphon.Status().Running
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing aether (%s)...", body.Version))

	info, err := aether.Install(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if wasAetherRunning {
				if err := s.aether.Stop(); err != nil {
					return err
				}
			}
			if wasPsiphonRunning {
				if err := s.psiphon.Stop(); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "aether install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed aether v%s", info.Version))
	if wasAetherRunning || wasPsiphonRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.aether.Status()
	psiStatus := s.psiphon.Status()
	s.hub.Broadcast("aether_status", status)
	s.hub.Broadcast("psiphon_status", psiStatus)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "aether": status, "psiphon": psiStatus})
}

func (s *Server) handleAetherUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 96*1024*1024)
	if err := r.ParseMultipartForm(96 * 1024 * 1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart upload"})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return
	}
	defer file.Close()

	wasAetherRunning := s.aether.Status().Running
	wasPsiphonRunning := s.psiphon.Status().Running
	if wasAetherRunning {
		_ = s.aether.Stop()
	}
	if wasPsiphonRunning {
		_ = s.psiphon.Stop()
	}

	info, err := aether.InstallFromReader(r.Context(), file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir(), false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded aether v%s", info.Version))
	if wasAetherRunning || wasPsiphonRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.aether.Status()
	psiStatus := s.psiphon.Status()
	s.hub.Broadcast("aether_status", status)
	s.hub.Broadcast("psiphon_status", psiStatus)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "aether": status, "psiphon": psiStatus})
}

func (s *Server) handleAetherStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.aether.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := s.aether.Status()
	s.hub.Broadcast("aether_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"aether": status})
}

func (s *Server) handleAetherKeysList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": aether.ListKeys(s.cfg.AetherDir()),
	})
}

func (s *Server) handleAetherKeysRegister(w http.ResponseWriter, r *http.Request) {
	var body aether.RegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.UseProxy && s.isProxyRunning() {
		body.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", s.currentSocksPort(r.Context()))
	} else if bypass := s.tunMgr.BypassInfo(); bypass.Active && bypass.SOCKSPort > 0 {
		body.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypass.SOCKSPort)
	}
	s.proc.AppendLog("aether", "info", fmt.Sprintf("registering Aether WARP identities (%s)...", body.Kind))

	keys, err := aether.RegisterKeys(
		r.Context(),
		s.aether.BinPath(),
		s.cfg.AetherDir(),
		s.cfg.TmpDir(),
		body,
		func(line string) {
			s.proc.AppendLog("aether", "info", line)
		},
	)
	if err != nil {
		s.proc.AppendLog("aether", "error", "WARP identity registration failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("aether", "info", "Aether WARP identities registered successfully")
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) handleAetherKeyDelete(w http.ResponseWriter, r *http.Request) {
	file := strings.TrimSpace(r.PathValue("file"))
	if err := aether.DeleteKey(s.cfg.AetherDir(), file); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("aether", "info", "deleted WARP identity "+file)
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": aether.ListKeys(s.cfg.AetherDir()),
	})
}

type aetherScanRequest struct {
	ProfileID int64          `json:"profile_id"`
	Profile   *model.Profile `json:"profile"`
	UseProxy  bool           `json:"use_proxy"`
}

func (s *Server) handleAetherScan(w http.ResponseWriter, r *http.Request) {
	var body aetherScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	var target model.Profile
	if body.Profile != nil {
		target = *body.Profile
	} else if body.ProfileID > 0 {
		p, err := s.profiles.Get(r.Context(), body.ProfileID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		target = p
	} else {
		target = model.Profile{Protocol: "aether"}
	}
	target.Protocol = "aether"

	var scanOpts aether.ScanOptions
	if body.UseProxy && s.isProxyRunning() {
		scanOpts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", s.currentSocksPort(r.Context()))
	} else if bypass := s.tunMgr.BypassInfo(); bypass.Active {
		if runtime.GOOS == "linux" && bypass.SOMark > 0 {
			scanOpts.SOMark = bypass.SOMark
		} else if bypass.SOCKSPort > 0 {
			scanOpts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", bypass.SOCKSPort)
		}
	}

	s.proc.AppendLog("aether", "info", fmt.Sprintf("scanning Aether endpoints (%s)...", aether.NormalizeConfig(target).Protocol))
	res, err := s.aetherScanner.ScanWithOptions(r.Context(), target, scanOpts)
	if err != nil {
		s.proc.AppendLog("aether", "warn", "endpoint scan ended: "+err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("aether", "info", fmt.Sprintf("endpoint scan succeeded: %s", res.Endpoint))
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (s *Server) handleAetherScanCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := s.aetherScanner.Cancel()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": cancelled})
}

func (s *Server) handleAetherPreviewCommand(w http.ResponseWriter, r *http.Request) {
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body.Protocol = "aether"

	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	port := appSettings.Core.AetherListenPort
	if port <= 0 {
		port = aether.DefaultListenPort
	}
	psiPort := appSettings.Core.PsiphonListenPort
	if psiPort <= 0 {
		psiPort = 1821
	}
	ffPort := appSettings.Core.FirefoxVPNListenPort
	if ffPort <= 0 {
		ffPort = 1849
	}
	opts := aether.RunOptions{
		ListenPort: port,
		ConfigPath: filepath.Join(s.cfg.AetherDir(), aether.BaseConfigFile),
		LogLevel:   appSettings.Core.LogLevel,
	}
	ac := aether.NormalizeConfig(body)
	if aether.NeedsPsiphon(ac) {
		opts.PsiphonBinPath = s.psiphon.BinPath()
		opts.PsiphonStateDir = filepath.Join(s.cfg.PsiphonDir(), "aether-state")
		if ac.PsiphonMode == "chain" {
			opts.PsiphonBindPort = port + 1
		}
	}
	if body.Settings.DialerProxyID != nil && *body.Settings.DialerProxyID > 0 {
		if up, err := s.profiles.Get(r.Context(), *body.Settings.DialerProxyID); err == nil && model.IsPsiphonProtocol(up.Protocol) {
			opts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", psiPort)
		} else if err == nil && model.IsFirefoxVPNProtocol(up.Protocol) {
			opts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", ffPort)
		} else {
			opts.UpstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port+3)
		}
	} else if appSettings.TUN.Enabled && appSettings.TUN.SOFMark > 0 {
		opts.SOMark = appSettings.TUN.SOFMark
	}

	args, err := aether.BuildArgs(body, opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"command": aether.FormatCommand(args),
		"args":    args,
	})
}
