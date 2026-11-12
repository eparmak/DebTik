package api

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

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

	totalDomains := 0
	if s.webfilterMgr != nil {
		status := s.webfilterMgr.GetStatus()
		totalDomains = status.TotalDomains
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":        "success",
		"message":       "Feed update started in background",
		"total_domains": totalDomains,
	})
}

func (s *Server) handleGetWebFilterFeedsProgress(w http.ResponseWriter, r *http.Request) {
	if s.webfilterMgr == nil {
		writeJSON(w, http.StatusOK, webfilter.FeedSyncProgress{
			Running: false,
		})
		return
	}
	progress := s.webfilterMgr.GetFeedSyncProgress()
	writeJSON(w, http.StatusOK, progress)
}

func (s *Server) handleListWebFilterGroups(w http.ResponseWriter, r *http.Request) {
	groups := s.webfilterMgr.ListCustomGroups()
	if groups == nil {
		groups = []webfilter.CustomGroup{}
	}
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleSaveWebFilterGroup(w http.ResponseWriter, r *http.Request) {
	var grp webfilter.CustomGroup
	if err := json.NewDecoder(r.Body).Decode(&grp); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}

	if strings.TrimSpace(grp.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Group name is required"})
		return
	}

	saved, err := s.webfilterMgr.SaveCustomGroup(grp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"group":  saved,
	})
}

func (s *Server) handleDeleteWebFilterGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing group id"})
		return
	}

	if err := s.webfilterMgr.DeleteCustomGroup(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
	})
}

func (s *Server) handleSearchWebFilterDomains(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit := 50
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 && l <= 100 {
			limit = l
		}
	}

	results := s.webfilterMgr.SearchDomains(q, limit)
	if results == nil {
		results = []webfilter.DomainSearchResult{}
	}
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleGetWebFilterCategoryDomains(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing category id"})
		return
	}

	page := 1
	if pStr := r.URL.Query().Get("page"); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			page = p
		}
	}
	limit := 100
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 && l <= 500 {
			limit = l
		}
	}
	q := r.URL.Query().Get("q")

	domains, total, err := s.webfilterMgr.GetCategoryDomainsPaginated(id, page, limit, q)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"category_id": id,
		"page":        page,
		"limit":       limit,
		"total":       total,
		"domains":     domains,
	})
}

func (s *Server) handleWebFilterBlockPagePreview(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		domain = "restricted-site.com"
	}
	cat := r.URL.Query().Get("category")
	if cat == "" {
		cat = "Gambling & Adult Content"
	}
	pol := r.URL.Query().Get("policy")
	if pol == "" {
		pol = "Default Protection"
	}
	s.webfilterMgr.ServeBlockPage(w, r, webfilter.BlockInfo{
		Domain:    domain,
		Category:  cat,
		Policy:    pol,
		Reason:    "Access restricted by network policy",
		ClientIP:  extractRequestIP(r),
		Timestamp: time.Now(),
	})
}

func extractRequestIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
