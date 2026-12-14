package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"c2ray/internal/snispoof"
)

func (s *Server) handleSNISpoofScan(w http.ResponseWriter, r *http.Request) {
	var body snispoof.ScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	var directDNS []string
	if appSettings, err := s.settings.GetAll(r.Context()); err == nil {
		directDNS = appSettings.DNS.DirectServers
	}

	ev, err := s.sniScanner.Scan(r.Context(), body, snispoof.ScanOptions{
		Bypass:    s.tunMgr.BypassInfo(),
		DirectDNS: directDNS,
	})
	if err != nil {
		if errors.Is(err, snispoof.ErrScanAlreadyRunning) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": ev})
}

func (s *Server) handleSNISpoofScanCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := s.sniScanner.Cancel()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": cancelled})
}
