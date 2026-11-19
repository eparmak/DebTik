package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDaemonHandlers(t *testing.T) {
	mux := http.NewServeMux()
	s := &Server{mux: mux}

	mux.HandleFunc("GET /api/system/daemons", s.handleListDaemons)
	mux.HandleFunc("POST /api/system/daemons/{id}/action", s.handleControlDaemon)
	mux.HandleFunc("POST /api/system/daemons/bulk", s.handleBulkControlDaemons)

	// Test GET /api/system/daemons
	req := httptest.NewRequest("GET", "/api/system/daemons", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Services []map[string]any `json:"services"`
		Summary  map[string]any   `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if len(resp.Services) == 0 {
		t.Fatal("expected at least 1 service in response")
	}

	// Verify bird or debtik exists in services
	found := false
	for _, svc := range resp.Services {
		if svc["id"] == "bird" || svc["id"] == "debtik" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected bird or debtik in services list")
	}
}
