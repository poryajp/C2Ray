package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"c2ray/internal/dnstunnel"
	"c2ray/internal/model"
	"c2ray/internal/xray/updater"
)

func (s *Server) handleDNSTunnelStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"dnstunnel": s.dnstunnel.Status(),
	})
}

func (s *Server) handleDNSTunnelReleases(w http.ResponseWriter, r *http.Request) {
	engine := dnstunnel.NormalizeEngine(r.URL.Query().Get("engine"))
	if engine == dnstunnel.EngineSoar {
		writeJSON(w, http.StatusOK, map[string]any{"releases": []updater.ReleaseInfo{}})
		return
	}
	useProxy := r.URL.Query().Get("use_proxy") == "true"
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(useProxy && s.isProxyRunning(), socksPort, 30*time.Second)

	releases, err := dnstunnel.ListReleases(r.Context(), engine, client, "", 15)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

type installDNSTunnelRequest struct {
	Engine    string `json:"engine"`
	Version   string `json:"version"`
	UseProxy  bool   `json:"use_proxy"`
	MirrorURL string `json:"mirror_url"`
}

func (s *Server) handleDNSTunnelInstall(w http.ResponseWriter, r *http.Request) {
	var body installDNSTunnelRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	engine := dnstunnel.NormalizeEngine(body.Engine)
	if engine == dnstunnel.EngineSoar {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "soar is built into c2ray and does not need installation"})
		return
	}

	curStatus := s.dnstunnel.Status()
	wasUsingEngine := curStatus.Running && curStatus.ActiveEngine == engine
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 5*time.Minute)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installing %s (%s)...", engine, body.Version))

	info, err := dnstunnel.Install(r.Context(), engine, updater.InstallOptions{
		Version:   body.Version,
		BinDir:    s.cfg.BinDir(),
		TmpDir:    s.cfg.TmpDir(),
		MirrorURL: body.MirrorURL,
		Client:    client,
		OnProgress: func(p updater.DownloadProgress) {
			s.hub.Broadcast("download_progress", p)
		},
		BeforeSwap: func() error {
			if wasUsingEngine {
				return s.dnstunnel.Stop()
			}
			return nil
		},
	})
	if err != nil {
		s.proc.AppendLog("c2ray", "error", fmt.Sprintf("%s install failed: %s", engine, err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("installed %s v%s", engine, info.Version))
	if wasUsingEngine {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.dnstunnel.Status()
	s.hub.Broadcast("dnstunnel_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "dnstunnel": status})
}

func (s *Server) handleDNSTunnelUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 96*1024*1024)
	if err := r.ParseMultipartForm(96 * 1024 * 1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart upload"})
		return
	}
	engine := dnstunnel.NormalizeEngine(r.FormValue("engine"))
	if engine == dnstunnel.EngineSoar {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "soar is built into c2ray and does not support upload"})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return
	}
	defer file.Close()

	curStatus := s.dnstunnel.Status()
	wasUsingEngine := curStatus.Running && curStatus.ActiveEngine == engine
	if wasUsingEngine {
		_ = s.dnstunnel.Stop()
	}

	info, err := dnstunnel.InstallFromReader(r.Context(), engine, file, hdr.Filename, s.cfg.BinDir(), s.cfg.TmpDir())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("uploaded %s (%s)", engine, info.Version))
	if wasUsingEngine {
		_ = s.startActiveConfiguration(r.Context())
	}
	status := s.dnstunnel.Status()
	s.hub.Broadcast("dnstunnel_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"core": info, "dnstunnel": status})
}

func (s *Server) handleDNSTunnelStop(w http.ResponseWriter, _ *http.Request) {
	if err := s.dnstunnel.Stop(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := s.dnstunnel.Status()
	s.hub.Broadcast("dnstunnel_status", status)
	writeJSON(w, http.StatusOK, map[string]any{"dnstunnel": status})
}

func (s *Server) handleDNSTunnelPreviewConfig(w http.ResponseWriter, r *http.Request) {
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
	port := appSettings.Core.DNSTunnelListenPort
	if port <= 0 {
		port = dnstunnel.DefaultListenPort
	}
	body = s.resolveDNSTunnelPool(r.Context(), body)
	res, err := dnstunnel.RenderConfig(body, port, "", appSettings.Core.LogLevel)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	if strings.TrimSpace(res.Resolvers) == "" {
		res.Resolvers = "# discovery / default"
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) resolveDNSTunnelPool(ctx context.Context, p model.Profile) model.Profile {
	if p.Settings.DNSTunnel == nil || p.Settings.DNSTunnel.ResolverProfileID == nil || *p.Settings.DNSTunnel.ResolverProfileID <= 0 {
		return p
	}
	if pool, err := s.dnsResolvers.Get(ctx, *p.Settings.DNSTunnel.ResolverProfileID); err == nil {
		return dnstunnel.MergeProfileResolvers(p, pool.Resolvers)
	}
	return p
}

func (s *Server) handleDNSResolversList(w http.ResponseWriter, r *http.Request) {
	items, err := s.dnsResolvers.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []model.DNSResolverProfile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": items,
		"kevinnet": dnstunnel.GetKevinNetStatus(s.cfg.DNSTunnelDir()),
	})
}

type dnsResolverProfileReq struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Source      string   `json:"source"`
	Resolvers   []string `json:"resolvers"`
	RawText     string   `json:"raw_text"`
}

func parseDNSResolverReqList(req dnsResolverProfileReq) ([]string, bool, int) {
	var combined []string
	combined = append(combined, dnstunnel.NormalizeResolverList(req.Resolvers)...)
	truncated := false
	invalid := 0
	if strings.TrimSpace(req.RawText) != "" {
		parsed, trunc, inv := dnstunnel.ParseResolversAndCIDRs(req.RawText, 4096)
		combined = append(combined, parsed...)
		truncated = trunc
		invalid = inv
	}
	return dnstunnel.NormalizeResolverList(combined), truncated, invalid
}

func (s *Server) handleDNSResolverCreate(w http.ResponseWriter, r *http.Request) {
	var body dnsResolverProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	list, truncated, invalid := parseDNSResolverReqList(body)
	created, err := s.dnsResolvers.Create(r.Context(), model.DNSResolverProfile{
		Name:        body.Name,
		Description: body.Description,
		Source:      body.Source,
		Resolvers:   list,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"profile":   created,
		"truncated": truncated,
		"invalid":   invalid,
	})
}

func (s *Server) handleDNSResolverUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid resolver profile id"})
		return
	}
	var body dnsResolverProfileReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	list, truncated, invalid := parseDNSResolverReqList(body)
	updated, err := s.dnsResolvers.Update(r.Context(), model.DNSResolverProfile{
		ID:          id,
		Name:        body.Name,
		Description: body.Description,
		Source:      body.Source,
		Resolvers:   list,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profile":   updated,
		"truncated": truncated,
		"invalid":   invalid,
	})
}

func (s *Server) handleDNSResolverDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid resolver profile id"})
		return
	}
	if err := s.dnsResolvers.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type kevinNetUpdateReq struct {
	UseProxy  bool   `json:"use_proxy"`
	MirrorURL string `json:"mirror_url"`
}

func (s *Server) handleKevinNetUpdate(w http.ResponseWriter, r *http.Request) {
	var body kevinNetUpdateReq
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(body.UseProxy && s.isProxyRunning(), socksPort, 45*time.Second)

	dsInfo, list, err := dnstunnel.DownloadKevinNetDataset(r.Context(), s.cfg.DNSTunnelDir(), client, body.MirrorURL)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	pool, err := s.dnsResolvers.UpsertByName(r.Context(), model.DNSResolverProfile{
		Name:        "KevinNet DNS",
		Description: "MIT-licensed KevinNet + Soar public & IR resolver dataset",
		Source:      "kevinnet",
		Resolvers:   list,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kevinnet": dsInfo,
		"profile":  pool,
	})
}

func (s *Server) handleDNSTunnelScan(w http.ResponseWriter, r *http.Request) {
	var body dnstunnel.ScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Profile == nil && body.ProfileID > 0 {
		if p, err := s.profiles.Get(r.Context(), body.ProfileID); err == nil {
			body.Profile = &p
		}
	}
	if body.ResolverProfileID != nil && *body.ResolverProfileID > 0 {
		if pool, err := s.dnsResolvers.Get(r.Context(), *body.ResolverProfileID); err == nil {
			body.Resolvers = append(body.Resolvers, pool.Resolvers...)
		}
	}
	if bypass := s.tunMgr.BypassInfo(); bypass.Active && bypass.SOMark > 0 {
		body.SOMark = bypass.SOMark
	}

	ev, err := s.dnsScanner.Scan(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "event": ev})
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (s *Server) handleDNSTunnelScanCancel(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"cancelled": s.dnsScanner.Cancel(),
	})
}

func (s *Server) handleDNSTunnelScanStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"running": s.dnsScanner.Running(),
	})
}
