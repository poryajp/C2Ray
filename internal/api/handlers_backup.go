package api

import (
	"encoding/json"
	"net/http"

	"c2ray/internal/store"
)

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	bundle, err := store.ExportBackup(r.Context(), s.store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="c2ray-backup.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleBackupImport(w http.ResponseWriter, r *http.Request) {
	var bundle store.BackupBundle
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024*1024)).Decode(&bundle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid backup JSON"})
		return
	}

	wasRunning := s.proc.Status().Running
	if wasRunning {
		_ = s.proc.Stop()
		_ = s.tunMgr.Cleanup()
	}

	summary, err := store.RestoreBackup(r.Context(), s.store, bundle)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	s.mu.Lock()
	s.activeBalancerID = 0
	s.mu.Unlock()

	if wasRunning {
		_ = s.startActiveConfiguration(r.Context())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"restored": summary,
	})
}
