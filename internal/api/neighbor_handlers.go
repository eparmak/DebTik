package api

import (
	"encoding/json"
	"net/http"

	"debtik/internal/neighbor"
)

func (s *Server) handleListNeighbors(w http.ResponseWriter, r *http.Request) {
	if s.neighborMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"neighbors": []any{},
			"summary": map[string]any{
				"total_discovered": 0,
				"enabled":          false,
			},
		})
		return
	}

	neighbors, err := s.neighborMgr.ListNeighbors()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary := s.neighborMgr.GetSummary()

	writeJSON(w, http.StatusOK, map[string]any{
		"neighbors": neighbors,
		"summary":   summary,
	})
}

func (s *Server) handleGetNeighborDiscoverySettings(w http.ResponseWriter, r *http.Request) {
	if s.neighborMgr == nil {
		writeJSON(w, http.StatusOK, neighbor.NeighborSettings{
			Enabled:     false,
			LLDPEnabled: true,
			CDPEnabled:  true,
		})
		return
	}

	st := s.neighborMgr.GetSettings()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateNeighborDiscoverySettings(w http.ResponseWriter, r *http.Request) {
	if s.neighborMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "neighbor discovery manager not configured")
		return
	}

	var req neighbor.NeighborSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.neighborMgr.UpdateSettings(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	st := s.neighborMgr.GetSettings()
	writeJSON(w, http.StatusOK, st)
}
