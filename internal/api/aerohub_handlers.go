package api

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"debtik/internal/aerohub"
	"debtik/internal/auth"
)

func requireAeroHUBAdmin(w http.ResponseWriter, r *http.Request) bool {
	sess := getSessionFromContext(r.Context())
	if sess == nil || sess.Role != auth.RoleFull {
		writeError(w, http.StatusForbidden, "AeroHUB administration requires full privileges")
		return false
	}
	return true
}
func (s *Server) handleAeroHUBGetConfig(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.vpnMgr.AeroHUB.Config())
}
func (s *Server) handleAeroHUBSaveConfig(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	var c aerohub.Config
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.validateAeroHUBTLSCA(c.TLSCAName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.vpnMgr.AeroHUB.UpdateConfig(c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.vpnMgr.AeroHUB.Config())
}
func (s *Server) handleAeroHUBListClients(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.vpnMgr.AeroHUB.ListClients())
}
func (s *Server) handleAeroHUBCreateClient(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	client, profile, err := s.vpnMgr.AeroHUB.CreateClient(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = s.attachAeroHUBTLSCA(&profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"client": client, "profile": profile})
}
func (s *Server) handleAeroHUBClientProfile(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	profile, reissued, err := s.vpnMgr.AeroHUB.ProfileWithCredentialRepair(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err = s.attachAeroHUBTLSCA(&profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reissued {
		w.Header().Set("X-AeroHUB-Credentials-Reissued", "true")
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, profile)
}
func (s *Server) handleAeroHUBDeleteClient(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	if err := s.vpnMgr.AeroHUB.DeleteClient(r.PathValue("id")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "AeroHUB client deleted"})
}
func (s *Server) handleAeroHUBSetClientState(w http.ResponseWriter, r *http.Request) {
	if !requireAeroHUBAdmin(w, r) {
		return
	}
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.vpnMgr.AeroHUB.SetClientDisabled(r.PathValue("id"), req.Disabled); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"disabled": req.Disabled})
}
func (s *Server) handleAeroHUBClientConfig(w http.ResponseWriter, r *http.Request) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) < 7 || !strings.EqualFold(authz[:7], "Bearer ") {
		writeError(w, http.StatusUnauthorized, "client enrollment token required")
		return
	}
	profile, err := s.vpnMgr.AeroHUB.ProfileForToken(strings.TrimSpace(authz[7:]))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or revoked client token")
		return
	}
	if err = s.attachAeroHUBTLSCA(&profile); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) validateAeroHUBTLSCA(name string) error {
	if strings.TrimSpace(name) == "" {
		return nil
	}
	if s.certMgr == nil {
		return fmt.Errorf("certificate manager is unavailable")
	}
	info, err := s.certMgr.GetCertificate(name)
	if err != nil {
		return err
	}
	if !info.IsCA {
		return fmt.Errorf("selected TLS trust certificate %q must be a CA certificate", name)
	}
	data, err := s.certMgr.CertificatePEM(name)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("selected CA certificate %q contains no valid PEM certificate", name)
	}
	return nil
}

func (s *Server) attachAeroHUBTLSCA(profile *aerohub.ClientProfile) error {
	if profile == nil || profile.TLSCAName == "" {
		return nil
	}
	if err := s.validateAeroHUBTLSCA(profile.TLSCAName); err != nil {
		return err
	}
	data, err := s.certMgr.CertificatePEM(profile.TLSCAName)
	if err != nil {
		return err
	}
	profile.TLSCAPEM = string(data)
	return nil
}
