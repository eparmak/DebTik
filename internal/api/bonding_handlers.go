package api

import (
	"encoding/json"
	"net/http"

	"debtik/internal/bonding"
)

// handleListBonds returns all configured bond interfaces.
func (s *Server) handleListBonds(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	bonds, err := s.bondMgr.ListBonds()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bonds)
}

// handleGetBond returns a specific bond interface.
func (s *Server) handleGetBond(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	b, err := s.bondMgr.GetBond(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleCreateBond creates a new bond interface.
func (s *Server) handleCreateBond(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	var req bonding.CreateBondRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	b, err := s.bondMgr.CreateBond(req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, b)
}

// handleUpdateBond updates an existing bond interface.
func (s *Server) handleUpdateBond(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	var req bonding.UpdateBondRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	b, err := s.bondMgr.UpdateBond(name, req)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleDeleteBond removes a bond interface and releases its slaves.
func (s *Server) handleDeleteBond(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	if err := s.bondMgr.DeleteBond(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "name": name})
}

// handleSetBondState enables or disables a bond interface.
func (s *Server) handleSetBondState(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	b, err := s.bondMgr.SetBondState(name, req.Disabled)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleAddBondSlave adds a slave interface to a bond.
func (s *Server) handleAddBondSlave(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Slave string `json:"slave"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	b, err := s.bondMgr.AddSlave(name, req.Slave)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleRemoveBondSlave detaches a slave interface from a bond.
func (s *Server) handleRemoveBondSlave(w http.ResponseWriter, r *http.Request) {
	if s.bondMgr == nil {
		writeError(w, http.StatusInternalServerError, "bonding manager not initialized")
		return
	}
	name := r.PathValue("name")
	slave := r.PathValue("slave")
	b, err := s.bondMgr.RemoveSlave(name, slave)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, b)
}
