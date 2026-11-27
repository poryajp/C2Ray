package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"c2ray/internal/model"
)

func (s *Server) handleBalancersList(w http.ResponseWriter, r *http.Request) {
	list, err := s.balancers.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []model.BalancerGroup{}
	}
	s.mu.Lock()
	activeBal := s.activeBalancerID
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"balancers":          list,
		"active_balancer_id": activeBal,
	})
}

func (s *Server) handleBalancerCreate(w http.ResponseWriter, r *http.Request) {
	var body model.BalancerGroup
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Name == "" || len(body.MemberIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "balancer name and at least one member are required"})
		return
	}
	created, err := s.balancers.Create(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"balancer": created})
}

func (s *Server) handleBalancerUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid balancer id"})
		return
	}
	var body model.BalancerGroup
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body.ID = id
	updated, err := s.balancers.Update(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	isActive := s.activeBalancerID == id
	s.mu.Unlock()
	if isActive && s.proc.Status().Running {
		_ = s.startActiveConfiguration(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"balancer": updated})
}

func (s *Server) handleBalancerDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid balancer id"})
		return
	}
	if err := s.balancers.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	if s.activeBalancerID == id {
		s.activeBalancerID = 0
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBalancerActivate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid balancer id"})
		return
	}
	if _, err := s.balancers.Get(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.activeBalancerID = id
	s.mu.Unlock()

	var warning string
	if s.proc.Status().Installed {
		if err := s.startActiveConfiguration(r.Context()); err != nil {
			warning = err.Error()
		}
	} else {
		warning = "Balancer selected, but Xray binary is not installed yet."
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"active_balancer_id": id,
		"core":               s.proc.Status(),
		"warning":            warning,
	})
}

func (s *Server) loadBalancerMembers(ctx context.Context, memberIDs []int64) []model.Profile {
	members := make([]model.Profile, 0, len(memberIDs))
	for _, pid := range memberIDs {
		if p, err := s.profiles.Get(ctx, pid); err == nil {
			members = append(members, p)
		}
	}
	return members
}
