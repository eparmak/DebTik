package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"debtik/internal/logging"
	"debtik/internal/system"
)

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	list := s.servicesMgr.ListServices()
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpdateService(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Port        int    `json:"port"`
		Disabled    bool   `json:"disabled"`
		Certificate string `json:"certificate"`
		Comment     string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.servicesMgr.SetService(name, req.Port, req.Disabled, req.Certificate); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	svc, _ := s.servicesMgr.GetService(name)
	writeJSON(w, http.StatusOK, svc)
}

func (s *Server) handleSetServiceState(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.servicesMgr.SetServiceState(name, req.Disabled); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	svc, _ := s.servicesMgr.GetService(name)
	writeJSON(w, http.StatusOK, svc)
}

func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if lVal, err := strconv.Atoi(lStr); err == nil && lVal > 0 {
			limit = lVal
		}
	}
	filter := r.URL.Query().Get("q")
	if filter == "" {
		filter = r.URL.Query().Get("filter")
	}
	if filter == "" {
		filter = r.URL.Query().Get("where")
	}

	if limit > 1000 {
		limit = 1000
	}
	topic := strings.ToLower(r.URL.Query().Get("topic"))
	source := strings.ToLower(r.URL.Query().Get("source"))
	level := strings.ToLower(r.URL.Query().Get("level"))
	query := strings.ToLower(filter)
	since := strings.ToLower(r.URL.Query().Get("since"))
	sinceArg := map[string]string{"15m": "15 minutes ago", "1h": "1 hour ago", "6h": "6 hours ago", "24h": "24 hours ago", "7d": "7 days ago"}[since]
	if since == "" || since == "24h" {
		sinceArg = "24 hours ago"
	} else if since == "all" {
		sinceArg = ""
	} else if sinceArg == "" {
		writeError(w, http.StatusBadRequest, "invalid since value")
		return
	}
	logger := logging.GetLogger()
	logs := logger.List(2000, "")
	// Pull the system journal as well as in-process events. This includes kernel
	// firewall LOG target records, tagged with their originating module.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	args := []string{"-n", "2000", "--no-pager", "-o", "json", "--output-fields=MESSAGE,__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_TRANSPORT,PRIORITY"}
	if sinceArg != "" {
		args = append(args, "--since", sinceArg)
	}
	out, journalErr := exec.CommandContext(ctx, "journalctl", args...).Output()
	if journalErr != nil {
		writeError(w, http.StatusServiceUnavailable, "system journal unavailable: "+journalErr.Error())
		return
	}
	{
		for _, line := range strings.Split(string(out), "\n") {
			var row map[string]any
			if json.Unmarshal([]byte(line), &row) != nil {
				continue
			}
			msg, _ := row["MESSAGE"].(string)
			if msg == "" {
				continue
			}
			unit, _ := row["_SYSTEMD_UNIT"].(string)
			ident, _ := row["SYSLOG_IDENTIFIER"].(string)
			module := strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".scope")
			if module == "" {
				module = ident
			}
			if module == "" {
				module = "system"
			}
			transport, _ := row["_TRANSPORT"].(string)
			isUlogd := strings.EqualFold(ident, "ulogd") || strings.EqualFold(module, "ulogd2") || strings.EqualFold(module, "ulogd")
			isPktLog := strings.Contains(msg, "IN=") && strings.Contains(msg, "OUT=")
			if strings.EqualFold(transport, "kernel") || strings.EqualFold(ident, "kernel") || isUlogd || isPktLog {
				if isUlogd || isPktLog {
					module = "firewall"
				} else {
					module = "kernel"
					low := strings.ToLower(msg)
					if strings.Contains(low, "fw_") || strings.Contains(low, "firewall") || strings.Contains(low, "iptables") || strings.Contains(low, "nftables") || strings.Contains(low, "drop:") || strings.Contains(low, "reject:") {
						module = "firewall"
					}
				}
			}
			priority, _ := row["PRIORITY"].(string)
			severity := map[string]string{"0": "emergency", "1": "alert", "2": "critical", "3": "error", "4": "warning", "5": "notice", "6": "info", "7": "debug"}[priority]
			if severity != "" {
				module += "," + severity
			}
			stamp, _ := row["__REALTIME_TIMESTAMP"].(string)
			tm := time.Now()
			if us, e := strconv.ParseInt(stamp, 10, 64); e == nil {
				tm = time.UnixMicro(us)
			}
			logs = append(logs, logging.LogEntry{Time: tm, Topics: module, Message: msg})
		}
	}
	sort.SliceStable(logs, func(i, j int) bool { return logs[i].Time.After(logs[j].Time) })
	filtered := logs[:0]
	for _, entry := range logs {
		if query != "" && !strings.Contains(strings.ToLower(entry.Message+" "+entry.Topics), query) {
			continue
		}
		if topic != "" && !strings.Contains(strings.ToLower(entry.Topics), topic) {
			continue
		}
		if source != "" && !strings.Contains(strings.ToLower(entry.Topics), source) {
			continue
		}
		if level != "" && !strings.Contains(strings.ToLower(entry.Topics), level) {
			continue
		}
		filtered = append(filtered, entry)
	}
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total": len(filtered),
		"logs":  filtered,
	})
}

func (s *Server) handleListDaemons(w http.ResponseWriter, r *http.Request) {
	services, summary, err := system.GetDaemonServices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"services": services,
		"summary":  summary,
	})
}

func (s *Server) handleControlDaemon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Action string `json:"action"` // "start", "stop", "restart"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := system.ControlDaemonService(id, req.Action); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      id,
		"action":  req.Action,
		"message": fmt.Sprintf("Service %s %sed successfully", id, req.Action),
	})
}

func (s *Server) handleBulkControlDaemons(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // "start_all", "stop_all", "restart_all"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := system.ControlAllDaemonServices(req.Action)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
