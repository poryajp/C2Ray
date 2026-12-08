package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/psiphon"
	"c2ray/internal/xray/updater"
)

func (s *Server) handlePsiphonStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"psiphon": s.psiphon.Status(),
	})
}

func (s *Server) handlePsiphonReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := psiphon.ListReleases(r.Context(), client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

func (s *Server) handlePsiphonInstall(w http.ResponseWriter, r *http.Request) {
	var body installCoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	wasRunning := s.psiphon.Status().Running
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing psiphon (%s)...", body.Version))

	info, err := psiphon.Install(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if wasRunning {
				return s.psiphon.Stop()
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "psiphon install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed psiphon (%s)", info.Version))
	if wasRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.psiphon.Status()
	s.hub.Broadcast("psiphon_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "psiphon": status})
}

func (s *Server) handlePsiphonUpload(w http.ResponseWriter, r *http.Request) {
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

	wasRunning := s.psiphon.Status().Running
	if wasRunning {
		_ = s.psiphon.Stop()
	}

	info, err := psiphon.InstallFromReader(r.Context(), file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir(), false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded psiphon (%s)", info.Version))
	if wasRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.psiphon.Status()
	s.hub.Broadcast("psiphon_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "psiphon": status})
}

func (s *Server) handlePsiphonStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.psiphon.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := s.psiphon.Status()
	s.hub.Broadcast("psiphon_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"psiphon": status})
}

func (s *Server) handlePsiphonPreviewConfig(w http.ResponseWriter, r *http.Request) {
	var body model.Profile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	port := appSettings.Core.PsiphonListenPort
	if port <= 0 {
		port = psiphon.DefaultListenPort
	}
	mode := "bridge"
	if model.IsStandalonePsiphonProfile(body, s.proc.Status().Installed) {
		mode = "standalone"
	}
	var upstreamURL string
	if body.Settings.DialerProxyID != nil && *body.Settings.DialerProxyID > 0 {
		upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", port+3)
		if up, err := s.profiles.Get(r.Context(), *body.Settings.DialerProxyID); err == nil {
			switch {
			case stringsEqualFold(up.Protocol, "aether"):
				ap := appSettings.Core.AetherListenPort
				if ap <= 0 {
					ap = 1819
				}
				if up.Settings.Aether != nil && stringsEqualFold(up.Settings.Aether.PsiphonMode, "chain") {
					ap++
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", ap)
			case model.IsNativeHysteriaProfile(up):
				hp := appSettings.Core.HysteriaListenPort
				if hp <= 0 {
					hp = 1829
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", hp)
			case model.IsDNSTunnelProfile(up):
				dp := appSettings.Core.DNSTunnelListenPort
				if dp <= 0 {
					dp = 1839
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", dp)
			case model.IsFirefoxVPNProfile(up):
				fp := appSettings.Core.FirefoxVPNListenPort
				if fp <= 0 {
					fp = 1849
				}
				upstreamURL = fmt.Sprintf("socks5://127.0.0.1:%d", fp)
			}
		}
	}

	cfgJSON, _, warnings, err := psiphon.BuildConfig(body, psiphon.RunOptions{
		Mode:             mode,
		ListenPort:       port,
		UpstreamURL:      upstreamURL,
		Inbounds:         appSettings.Inbounds,
		PsiphonDir:       s.cfg.PsiphonDir(),
		MaterializeFiles: false,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"json":     cfgJSON,
		"warnings": warnings,
		"mode":     mode,
	})
}

func stringsEqualFold(a, b string) bool {
	return len(a) == len(b) && (a == b || (len(a) > 0 && equalFoldASCII(a, b)))
}

func equalFoldASCII(a, b string) bool {
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
