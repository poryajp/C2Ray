package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"c2ray/internal/model"
	"c2ray/internal/subscription"
	"c2ray/internal/xray/updater"
)

func (s *Server) handleSubscriptionsList(w http.ResponseWriter, r *http.Request) {
	list, err := s.subs.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []model.Subscription{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": list})
}

func (s *Server) handleSubscriptionCreate(w http.ResponseWriter, r *http.Request) {
	var body model.Subscription
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if body.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "subscription name is required"})
		return
	}
	created, err := s.subs.Create(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"subscription": created})
}

func (s *Server) handleSubscriptionUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return
	}
	var body model.Subscription
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	body.ID = id
	updated, err := s.subs.Update(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscription": updated})
}

func (s *Server) handleSubscriptionDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return
	}
	if err := s.subs.Delete(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSubscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id"})
		return
	}
	sub, err := s.subs.Get(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}

	socksPort := s.currentSocksPort(r.Context())
	client := updater.HTTPClient(sub.UseProxy && s.isProxyRunning(), socksPort, 45*time.Second)

	res, err := subscription.Fetch(r.Context(), sub, client)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if appSettings, err := s.settings.GetAll(r.Context()); err == nil {
		applyDefaultHysteriaCore(res.Profiles, "", appSettings.Core.HysteriaDefaultCore)
	}

	added, updated, removed, err := s.profiles.SyncSubscriptionProfiles(r.Context(), sub.ID, res.Profiles)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if err := s.subs.UpdateSyncMeta(r.Context(), sub.ID, res.UploadUsed, res.DownloadUsed, res.TotalBytes, res.ExpireAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	refreshed, _ := s.subs.Get(r.Context(), sub.ID)
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("refreshed subscription %q (+%d / ~%d / -%d)", sub.Name, added, updated, removed))
	writeJSON(w, http.StatusOK, map[string]any{
		"subscription": refreshed,
		"added":        added,
		"updated":      updated,
		"removed":      removed,
		"parse_errors": res.ParseErrors,
	})
}
