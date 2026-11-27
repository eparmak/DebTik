package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"debtik/internal/vpn"
)

func (s *Server) handleListNordVPNAccounts(w http.ResponseWriter, r *http.Request) {
	accounts := s.vpnMgr.NordVPN.ListAccounts()
	writeJSON(w, http.StatusOK, accounts)
}

func (s *Server) handleSaveNordVPNAccount(w http.ResponseWriter, r *http.Request) {
	var acc vpn.NordVPNAccount
	if err := json.NewDecoder(r.Body).Decode(&acc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}
	saved, err := s.vpnMgr.NordVPN.SaveAccount(acc)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNordVPNAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.vpnMgr.NordVPN.DeleteAccount(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSyncNordVPNAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	acc, err := s.vpnMgr.NordVPN.SyncAccountCredentials(id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, acc)
}

func (s *Server) handleListNordVPNCountries(w http.ResponseWriter, r *http.Request) {
	refresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	countries, err := s.vpnMgr.NordVPN.ListCountries(refresh)
	if err != nil && len(countries) == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, countries)
}

func (s *Server) handleListNordVPNServers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	country := q.Get("country")
	group := q.Get("group")
	limit, _ := strconv.Atoi(q.Get("limit"))
	refresh := q.Get("refresh") == "1" || q.Get("refresh") == "true"

	servers, err := s.vpnMgr.NordVPN.FetchServers(country, group, limit, refresh)
	if err != nil && len(servers) == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, servers)
}

func (s *Server) handleListNordVPNTunnels(w http.ResponseWriter, r *http.Request) {
	tunnels := s.vpnMgr.NordVPN.ListTunnels()
	writeJSON(w, http.StatusOK, tunnels)
}

func (s *Server) handleSaveNordVPNTunnel(w http.ResponseWriter, r *http.Request) {
	var tun vpn.NordVPNTunnel
	if err := json.NewDecoder(r.Body).Decode(&tun); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON: " + err.Error()})
		return
	}
	saved, err := s.vpnMgr.NordVPN.SaveTunnel(tun)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNordVPNTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.vpnMgr.NordVPN.DeleteTunnel(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSetNordVPNTunnelState(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON"})
		return
	}
	if err := s.vpnMgr.NordVPN.SetTunnelState(id, req.Disabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStartNordVPNTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.vpnMgr.NordVPN.StartTunnel(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "started"})
}

func (s *Server) handleStopNordVPNTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.vpnMgr.NordVPN.StopTunnel(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (s *Server) handleReconnectNordVPNTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.vpnMgr.NordVPN.ReconnectTunnel(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reconnected"})
}

func (s *Server) handleCheckNordVPNPublicIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ip, err := s.vpnMgr.NordVPN.CheckPublicIP(id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"public_ip": ip})
}
