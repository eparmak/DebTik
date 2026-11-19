package reverseproxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractClientIP(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		remoteAddr string
		expectedIP string
	}{
		{
			name:       "RemoteAddr only",
			headers:    nil,
			remoteAddr: "192.168.1.50:54321",
			expectedIP: "192.168.1.50",
		},
		{
			name: "X-Forwarded-For single",
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.195",
			},
			remoteAddr: "10.0.0.1:80",
			expectedIP: "203.0.113.195",
		},
		{
			name: "X-Forwarded-For multiple takes first",
			headers: map[string]string{
				"X-Forwarded-For": "198.51.100.4, 10.0.0.2, 127.0.0.1",
			},
			remoteAddr: "10.0.0.1:80",
			expectedIP: "198.51.100.4",
		},
		{
			name: "X-Real-IP fallback",
			headers: map[string]string{
				"X-Real-IP": "198.51.100.99",
			},
			remoteAddr: "10.0.0.1:80",
			expectedIP: "198.51.100.99",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "http://example.com/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			ip := ExtractClientIP(req)
			if ip == nil || ip.String() != tc.expectedIP {
				t.Fatalf("expected IP %s, got %v", tc.expectedIP, ip)
			}
		})
	}
}

func TestCheckRuleAccess(t *testing.T) {
	// Set up temporary mock GeoIP zone files
	tmpGeoDir, err := os.MkdirTemp("", "test_geoip_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpGeoDir)

	// Create GR zone (Greece)
	_ = os.WriteFile(filepath.Join(tmpGeoDir, "gr.zone"), []byte("195.251.0.0/16\n62.38.0.0/16\n"), 0644)
	// Create TR zone (Turkey)
	_ = os.WriteFile(filepath.Join(tmpGeoDir, "tr.zone"), []byte("212.156.0.0/16\n88.240.0.0/16\n"), 0644)

	SetGeoIPZonesDir(tmpGeoDir)
	defer ResetGeoCache()

	// Mock address list loader
	mockAddressLists := []staticAddrEntry{
		{Name: "LAN_Subnets", Address: "192.168.10.0/24", Disabled: false},
		{Name: "Bad_Actors", Address: "203.0.113.66", Disabled: false},
		{Name: "Ignored_List", Address: "10.99.0.0/16", Disabled: true},
	}
	addressListLoader = func() []staticAddrEntry {
		return mockAddressLists
	}
	defer func() {
		addressListLoader = defaultLoadAddressLists
	}()

	t.Run("Default settings allow all", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"ALL"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"NONE"},
		}
		req, _ := http.NewRequest("GET", "/", nil)
		req.RemoteAddr = "195.251.10.2:1234"
		allowed, reason := CheckRuleAccess(rule, req)
		if !allowed {
			t.Fatalf("expected allowed, got denied: %s", reason)
		}
	})

	t.Run("Denied IP direct match", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"ALL"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"192.168.1.100"},
		}
		req1, _ := http.NewRequest("GET", "/", nil)
		req1.RemoteAddr = "192.168.1.100:1234"
		allowed, _ := CheckRuleAccess(rule, req1)
		if allowed {
			t.Fatal("expected 192.168.1.100 to be denied")
		}

		req2, _ := http.NewRequest("GET", "/", nil)
		req2.RemoteAddr = "192.168.1.101:1234"
		allowed, _ = CheckRuleAccess(rule, req2)
		if !allowed {
			t.Fatal("expected 192.168.1.101 to be allowed")
		}
	})

	t.Run("Denied Address List match", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"ALL"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"Bad_Actors"},
		}
		req, _ := http.NewRequest("GET", "/", nil)
		req.RemoteAddr = "203.0.113.66:443"
		allowed, reason := CheckRuleAccess(rule, req)
		if allowed {
			t.Fatal("expected 203.0.113.66 in Bad_Actors to be denied")
		}
		if !strings.Contains(reason, "Bad_Actors") {
			t.Fatalf("expected reason to mention Bad_Actors, got: %s", reason)
		}
	})

	t.Run("Denied Country match", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"ALL"},
			DeniedCountries:    []string{"TR"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"NONE"},
		}
		// IP in TR zone
		reqTR, _ := http.NewRequest("GET", "/", nil)
		reqTR.RemoteAddr = "212.156.5.10:80"
		allowed, _ := CheckRuleAccess(rule, reqTR)
		if allowed {
			t.Fatal("expected Turkish IP to be denied")
		}

		// IP in GR zone
		reqGR, _ := http.NewRequest("GET", "/", nil)
		reqGR.RemoteAddr = "195.251.20.1:80"
		allowed, _ = CheckRuleAccess(rule, reqGR)
		if !allowed {
			t.Fatal("expected Greek IP to be allowed")
		}
	})

	t.Run("Regional Presets match", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"EU"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"NONE"},
		}
		// Greek IP (Greece is in EU)
		reqGR, _ := http.NewRequest("GET", "/", nil)
		reqGR.RemoteAddr = "195.251.20.1:80"
		if allowed, _ := CheckRuleAccess(rule, reqGR); !allowed {
			t.Fatal("expected Greek IP to be allowed by EU preset")
		}

		// Turkish IP (Turkey is not in EU preset)
		reqTR, _ := http.NewRequest("GET", "/", nil)
		reqTR.RemoteAddr = "212.156.5.10:80"
		if allowed, _ := CheckRuleAccess(rule, reqTR); allowed {
			t.Fatal("expected Turkish IP to be rejected by EU preset")
		}
	})

	t.Run("Allowed Country only allows matching country and private IPs", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"GR"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"ALL"},
			DeniedIPAddresses:  []string{"NONE"},
		}

		// Greek IP
		reqGR, _ := http.NewRequest("GET", "/", nil)
		reqGR.RemoteAddr = "195.251.20.1:80"
		allowed, _ := CheckRuleAccess(rule, reqGR)
		if !allowed {
			t.Fatal("expected Greek IP to be allowed")
		}

		// Non-Greek public IP (e.g. TR)
		reqTR, _ := http.NewRequest("GET", "/", nil)
		reqTR.RemoteAddr = "212.156.5.10:80"
		allowed, _ = CheckRuleAccess(rule, reqTR)
		if allowed {
			t.Fatal("expected Non-Greek public IP to be denied")
		}

		// Private LAN IP (must not be locked out)
		reqLAN, _ := http.NewRequest("GET", "/", nil)
		reqLAN.RemoteAddr = "192.168.1.50:5432"
		allowed, _ = CheckRuleAccess(rule, reqLAN)
		if !allowed {
			t.Fatal("expected Private LAN IP to be allowed even with country whitelist")
		}
	})

	t.Run("Allowed IP List restriction", func(t *testing.T) {
		rule := &Rule{
			AllowedCountries:   []string{"ALL"},
			DeniedCountries:    []string{"NONE"},
			AllowedIPAddresses: []string{"LAN_Subnets", "10.0.0.5"},
			DeniedIPAddresses:  []string{"NONE"},
		}

		// Client in LAN_Subnets (192.168.10.0/24)
		req1, _ := http.NewRequest("GET", "/", nil)
		req1.RemoteAddr = "192.168.10.45:80"
		if allowed, _ := CheckRuleAccess(rule, req1); !allowed {
			t.Fatal("expected 192.168.10.45 to be allowed")
		}

		// Exact IP
		req2, _ := http.NewRequest("GET", "/", nil)
		req2.RemoteAddr = "10.0.0.5:80"
		if allowed, _ := CheckRuleAccess(rule, req2); !allowed {
			t.Fatal("expected 10.0.0.5 to be allowed")
		}

		// Disallowed IP
		req3, _ := http.NewRequest("GET", "/", nil)
		req3.RemoteAddr = "192.168.1.1:80"
		if allowed, _ := CheckRuleAccess(rule, req3); allowed {
			t.Fatal("expected 192.168.1.1 to be denied")
		}
	})
}

func TestProxyHandlerAccessControlForbidden(t *testing.T) {
	// Create a dummy backend server
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend success"))
	}))
	defer backend.Close()

	rule := &Rule{
		ID:                 "rule-sec-test",
		Name:               "Protected Rule",
		Enabled:            true,
		Path:               "/",
		TargetURL:          backend.URL,
		AllowedCountries:   []string{"ALL"},
		DeniedCountries:    []string{"NONE"},
		AllowedIPAddresses: []string{"ALL"},
		DeniedIPAddresses:  []string{"10.99.99.99"},
	}

	handler, err := NewProxyHandler(rule, nil)
	if err != nil {
		t.Fatalf("failed to create proxy handler: %v", err)
	}

	// 1. Request from denied IP
	reqDenied, _ := http.NewRequest("GET", "http://example.com/test", nil)
	reqDenied.RemoteAddr = "10.99.99.99:12345"
	recDenied := httptest.NewRecorder()
	handler.ServeHTTP(recDenied, reqDenied)

	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected status 403 Forbidden, got %d", recDenied.Code)
	}
	body := recDenied.Body.String()
	if !strings.Contains(body, "403 Forbidden") || !strings.Contains(body, "10.99.99.99") {
		t.Fatalf("expected 403 HTML page mentioning denied IP, got: %s", body)
	}

	// 2. Request from allowed IP
	reqAllowed, _ := http.NewRequest("GET", "http://example.com/test", nil)
	reqAllowed.RemoteAddr = "10.99.99.1:12345"
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)

	if recAllowed.Code != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", recAllowed.Code)
	}
	if recAllowed.Body.String() != "backend success" {
		t.Fatalf("expected backend response, got: %s", recAllowed.Body.String())
	}
}
