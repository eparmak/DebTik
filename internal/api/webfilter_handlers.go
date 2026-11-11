package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"debtik/internal/webfilter"
)

func (s *Server) handleGetWebFilterStatus(w http.ResponseWriter, r *http.Request) {
	status := s.webfilterMgr.GetStatus()
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleGetWebFilterSettings(w http.ResponseWriter, r *http.Request) {
	settings := s.webfilterMgr.GetSettings()
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) handleSaveWebFilterSettings(w http.ResponseWriter, r *http.Request) {
	var settings webfilter.WebFilterSettings
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}

	if err := s.webfilterMgr.SaveSettings(settings); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":   "success",
		"settings": s.webfilterMgr.GetSettings(),
	})
}

func (s *Server) handleListWebFilterPolicies(w http.ResponseWriter, r *http.Request) {
	pols := s.webfilterMgr.ListPolicies()
	if pols == nil {
		pols = []webfilter.Policy{}
	}
	writeJSON(w, http.StatusOK, pols)
}

func (s *Server) handleSaveWebFilterPolicy(w http.ResponseWriter, r *http.Request) {
	var pol webfilter.Policy
	if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}

	if pol.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Policy name is required"})
		return
	}

	if err := s.webfilterMgr.SavePolicy(pol); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"policy": pol,
	})
}

func (s *Server) handleDeleteWebFilterPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing policy id"})
		return
	}

	if err := s.webfilterMgr.DeletePolicy(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
	})
}

func (s *Server) handleListWebFilterRules(w http.ResponseWriter, r *http.Request) {
	rules := s.webfilterMgr.ListCustomRules()
	if rules == nil {
		rules = []webfilter.CustomRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleSaveWebFilterRule(w http.ResponseWriter, r *http.Request) {
	var rule webfilter.CustomRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}

	if rule.Domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Domain is required"})
		return
	}

	if rule.Type != "allow" && rule.Type != "block" {
		rule.Type = "block"
	}

	if err := s.webfilterMgr.SaveCustomRule(rule); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"rule":   rule,
	})
}

func (s *Server) handleDeleteWebFilterRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing rule id"})
		return
	}

	if err := s.webfilterMgr.DeleteCustomRule(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
	})
}

func (s *Server) handleGetWebFilterLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 && l <= 500 {
			limit = l
		}
	}
	action := r.URL.Query().Get("action") // "blocked" or "allowed" or ""

	logs := s.webfilterMgr.GetLogs(limit, action)
	if logs == nil {
		logs = []webfilter.LogEntry{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleUpdateWebFilterFeeds(w http.ResponseWriter, r *http.Request) {
	go func() {
		_, _ = s.webfilterMgr.UpdateFeeds()
	}()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"message": "Feed update started in background",
	})
}
