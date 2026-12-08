package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"c2ray/internal/hysteria"
	"c2ray/internal/model"
	"c2ray/internal/xray/updater"
)

func (s *Server) handleHysteriaStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"hysteria": s.hysteria.Status(),
	})
}

func (s *Server) handleHysteriaReleases(w http.ResponseWriter, r *http.Request) {
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := hysteria.ListReleases(r.Context(), client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

func (s *Server) handleHysteriaInstall(w http.ResponseWriter, r *http.Request) {
	var body installCoreRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	wasHysteriaRunning := s.hysteria.Status().Running
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing hysteria (%s)...", body.Version))

	info, err := hysteria.Install(r.Context(), updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if wasHysteriaRunning {
				return s.hysteria.Stop()
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", "hysteria install failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed hysteria v%s", info.Version))
	if wasHysteriaRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.hysteria.Status()
	s.hub.Broadcast("hysteria_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "hysteria": status})
}

func (s *Server) handleHysteriaUpload(w http.ResponseWriter, r *http.Request) {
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

	wasHysteriaRunning := s.hysteria.Status().Running
	if wasHysteriaRunning {
		_ = s.hysteria.Stop()
	}

	info, err := hysteria.InstallFromReader(r.Context(), file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir(), false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded hysteria v%s", info.Version))
	if wasHysteriaRunning {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.hysteria.Status()
	s.hub.Broadcast("hysteria_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "hysteria": status})
}

func (s *Server) handleHysteriaStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.hysteria.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := s.hysteria.Status()
	s.hub.Broadcast("hysteria_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"hysteria": status})
}

func (s *Server) handleHysteriaPreviewConfig(w http.ResponseWriter, r *http.Request) {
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
	port := appSettings.Core.HysteriaListenPort
	if port <= 0 {
		port = hysteria.DefaultListenPort
	}
	mode := "bridge"
	if model.IsStandaloneHysteriaProfile(body, s.proc.Status().Installed) {
		mode = "standalone"
	}
	yamlStr, warnings, err := hysteria.BuildYAML(body, hysteria.RunOptions{
		Mode:             mode,
		ListenPort:       port,
		Inbounds:         appSettings.Inbounds,
		CoreSettings:     appSettings.Core,
		HysteriaDir:      s.cfg.HysteriaDir(),
		LogLevel:         appSettings.Core.LogLevel,
		MaterializeCerts: false,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"yaml":     yamlStr,
		"warnings": warnings,
		"mode":     mode,
	})
}
