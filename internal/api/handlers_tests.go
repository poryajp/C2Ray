package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"c2ray/internal/model"
	"c2ray/internal/store"
	"c2ray/internal/tester"
)

type runTestRequest struct {
	Mode       tester.TestMode `json:"mode"`
	ProfileIDs []int64         `json:"profile_ids"`
	Single     bool            `json:"single,omitempty"`
}

func (s *Server) handleTestsRun(w http.ResponseWriter, r *http.Request) {
	var body runTestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	switch body.Mode {
	case tester.ModeTCPing, tester.ModeDelay, tester.ModeSpeed:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid test mode; use tcping, delay, or speed"})
		return
	}

	allProfiles, err := s.profiles.List(r.Context(), store.ProfileFilter{})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	var targets []model.Profile
	if len(body.ProfileIDs) > 0 {
		want := make(map[int64]bool, len(body.ProfileIDs))
		for _, id := range body.ProfileIDs {
			want[id] = true
		}
		for _, p := range allProfiles {
			if want[p.ID] {
				targets = append(targets, p)
			}
		}
	} else {
		targets = allProfiles
	}

	appSettings, err := s.settings.GetAll(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	allMap := make(map[int64]model.Profile, len(allProfiles))
	for _, p := range allProfiles {
		allMap[p.ID] = p
	}
	if body.Single && len(targets) == 1 {
		jobID, err := s.tester.StartSingleTest(body.Mode, targets[0], appSettings, allMap)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.proc.AppendLog("c2ray", "info", fmt.Sprintf("started single %s test on %s", body.Mode, targets[0].Remark))
		writeJSON(w, http.StatusOK, map[string]any{
			"job_id": jobID,
			"mode":   body.Mode,
			"total":  1,
			"single": true,
		})
		return
	}
	jobID, err := s.tester.StartJob(body.Mode, targets, appSettings, allMap)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.proc.AppendLog("c2ray", "info", fmt.Sprintf("started %s test on %d server(s)", body.Mode, len(targets)))

	writeJSON(w, http.StatusOK, map[string]any{
		"job_id": jobID,
		"mode":   body.Mode,
		"total":  len(targets),
	})
}

func (s *Server) handleTestsCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := s.tester.Cancel()
	if cancelled {
		s.proc.AppendLog("c2ray", "info", "cancelling active server test job...")
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": cancelled})
}

func (s *Server) handleTestsStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.tester.Status())
}

func (s *Server) handleTestsExitIP(w http.ResponseWriter, r *http.Request) {
	if !s.isProxyRunning() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "No proxy core is running"})
		return
	}
	res, err := tester.CheckActiveExitIP(r.Context(), s.currentSocksPort(r.Context()))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type pruneTimeoutsRequest struct {
	Group string `json:"group"`
}

func (s *Server) handlePruneTimeouts(w http.ResponseWriter, r *http.Request) {
	var body pruneTimeoutsRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)

	var subID *int64
	defaultOnly := false
	switch body.Group {
	case "", "all":
	case "default":
		defaultOnly = true
	default:
		id, err := strconv.ParseInt(body.Group, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid group"})
			return
		}
		subID = &id
	}

	deleted, err := s.testRepo.DeleteTimeoutProfiles(r.Context(), subID, defaultOnly)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}
