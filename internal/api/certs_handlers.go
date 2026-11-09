package api

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"debtik/internal/certs"
)

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	list := s.certMgr.ListCertificates()
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDownloadCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	name := r.PathValue("name")
	certPEM, err := s.certMgr.CertificatePEM(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	// Keep filenames portable and prevent header injection. The PEM contains no key.
	filename := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(name, "_")
	if filename == "" || filename == "." || filename == ".." {
		filename = "certificate"
	}
	filename += ".crt"
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", fmt.Sprint(len(certPEM)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certPEM)
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	name := r.PathValue("name")
	c, err := s.certMgr.GetCertificate(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCreateCA(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	var req certs.CreateCARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	info, err := s.certMgr.CreateCA(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleCreateCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	var req certs.CreateCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	info, err := s.certMgr.CreateCertificate(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleImportCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	var req certs.ImportCertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	info, err := s.certMgr.ImportCertificate(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleIssueLetsEncrypt(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	var req certs.LetsEncryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()

	info, err := s.certMgr.IssueLetsEncrypt(ctx, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleExportCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	name := r.PathValue("name")
	certPEM, keyPEM, err := s.certMgr.ExportPEM(name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"name":     name,
		"cert_pem": certPEM,
		"key_pem":  keyPEM,
	})
}

func (s *Server) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	if s.certMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "certificates manager not configured")
		return
	}
	name := r.PathValue("name")

	// Prevent deletion if in use by www-ssl
	if s.servicesMgr != nil {
		if sslSvc, ok := s.servicesMgr.GetService("www-ssl"); ok {
			if strings.EqualFold(sslSvc.Certificate, name) && !sslSvc.Disabled {
				writeError(w, http.StatusBadRequest, "cannot delete certificate: actively in use by enabled www-ssl service")
				return
			}
		}
	}
	if s.vpnMgr != nil && s.vpnMgr.AeroHUB != nil {
		hubConfig := s.vpnMgr.AeroHUB.Config()
		if strings.EqualFold(hubConfig.TLSCAName, name) {
			writeError(w, http.StatusBadRequest, "cannot delete certificate: selected as AeroHUB Control URL trust CA")
			return
		}
	}

	if err := s.certMgr.DeleteCertificate(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "certificate deleted"})
}

func (s *Server) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		token = strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	}
	if s.certMgr == nil {
		http.NotFound(w, r)
		return
	}
	keyAuth, ok := s.certMgr.GetHTTP01Challenge(token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(keyAuth))
}
