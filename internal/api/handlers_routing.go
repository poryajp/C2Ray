package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"c2ray/internal/model"
)

func (s *Server) handleRoutingRulesList(w http.ResponseWriter, r *http.Request) {
	rules, err := s.routing.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if rules == nil {
		rules = []model.RoutingRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleRoutingRuleCreate(w http.ResponseWriter, r *http.Request) {
	var body model.RoutingRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.OutboundTag == "" {
		body.OutboundTag = "direct"
	}
	created, err := s.routing.Create(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rule": created})
}

func (s *Server) handleRoutingRuleUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule id"})
		return
	}
	var body model.RoutingRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body.ID = id
	updated, err := s.routing.Update(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": updated})
}

func (s *Server) handleRoutingRuleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule id"})
		return
	}
	if err := s.routing.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type reorderRulesRequest struct {
	IDs []int64 `json:"ids"`
}

func (s *Server) handleRoutingRulesReorder(w http.ResponseWriter, r *http.Request) {
	var body reorderRulesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := s.routing.Reorder(r.Context(), body.IDs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	rules, _ := s.routing.List(r.Context())
	if rules == nil {
		rules = []model.RoutingRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleRoutingPreset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	rules, err := s.routing.ApplyPreset(r.Context(), name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	if rules == nil {
		rules = []model.RoutingRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}
