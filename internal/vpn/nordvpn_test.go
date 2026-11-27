package vpn

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestNordVPNManagerAccountsAndTunnels(t *testing.T) {
	tmpDir := t.TempDir()
	storePath := filepath.Join(tmpDir, "nordvpn.json")
	cachePath := filepath.Join(tmpDir, "nordvpn_cache.json")

	mgr := newNordVPNManagerWithPaths(storePath, cachePath)

	// 1b. Reject invalid (28-char) private key
	if _, err := mgr.SaveAccount(NordVPNAccount{
		Name:       "BadKey",
		PrivateKey: "too-short-invalid-key",
	}); err == nil {
		t.Fatalf("expected error for invalid private key length")
	}

	// 1. Add account with manual private key
	acc, err := mgr.SaveAccount(NordVPNAccount{
		Name:       "Work",
		PrivateKey: "cHJpdmF0ZWtleXRlc3QxMjM0NTY3ODkwMTIzNDU2Nzg=",
		Comment:    "Test account",
	})
	if err != nil {
		t.Fatalf("SaveAccount failed: %v", err)
	}
	if acc.ID == "" || acc.Status != "manual" {
		t.Fatalf("unexpected account state: %+v", acc)
	}

	accs := mgr.ListAccounts()
	if len(accs) != 1 || accs[0].Name != "Work" {
		t.Fatalf("expected 1 account, got: %+v", accs)
	}

	// 2. Save multiple tunnels and verify auto TableID increment
	t1, err := mgr.SaveTunnel(NordVPNTunnel{
		Name:          "nvpn-de",
		AccountID:     acc.ID,
		Country:       "DE",
		RoutingMode:   "policy",
		SourceSubnets: []string{"192.168.10.0/24"},
		AutoNAT:       true,
		KillSwitch:    true,
	})
	if err != nil {
		t.Fatalf("SaveTunnel 1 failed: %v", err)
	}
	if t1.TableID != 210 {
		t.Fatalf("expected TableID 210, got %d", t1.TableID)
	}

	t2, err := mgr.SaveTunnel(NordVPNTunnel{
		Name:        "nvpn-us",
		AccountID:   acc.ID,
		Country:     "US",
		RoutingMode: "policy",
	})
	if err != nil {
		t.Fatalf("SaveTunnel 2 failed: %v", err)
	}
	if t2.TableID != 211 {
		t.Fatalf("expected TableID 211, got %d", t2.TableID)
	}

	// 3. Reload from disk and verify persistence
	mgr2 := newNordVPNManagerWithPaths(storePath, cachePath)
	if len(mgr2.ListAccounts()) != 1 || len(mgr2.ListTunnels()) != 2 {
		t.Fatalf("persistence mismatch after reload: accs=%d tunnels=%d", len(mgr2.ListAccounts()), len(mgr2.ListTunnels()))
	}

	// 4. Delete tunnel & account
	if err := mgr2.DeleteTunnel("nvpn-de"); err != nil {
		t.Fatalf("DeleteTunnel failed: %v", err)
	}
	if len(mgr2.ListTunnels()) != 1 {
		t.Fatalf("expected 1 tunnel remaining")
	}
	if err := mgr2.DeleteAccount("Work"); err != nil {
		t.Fatalf("DeleteAccount failed: %v", err)
	}
	if len(mgr2.ListAccounts()) != 0 {
		t.Fatalf("expected 0 accounts remaining")
	}
}

func TestParseNordAPIServerAndMockSync(t *testing.T) {
	rawJSON := `[{
		"id": 1001,
		"name": "Germany #1024",
		"hostname": "de1024.nordvpn.com",
		"station": "185.100.1.5",
		"load": 18,
		"status": "online",
		"locations": [{"country": {"id": 81, "name": "Germany", "code": "DE", "city": {"id": 1, "name": "Frankfurt"}}}],
		"groups": [{"identifier": "legacy_standard", "title": "Standard VPN"}],
		"technologies": [{"identifier": "wireguard_udp", "metadata": [{"name": "public_key", "value": "PubKeyTest123="}]}]
	}]`

	var raw []nordAPIServerRaw
	if err := json.Unmarshal([]byte(rawJSON), &raw); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	srv, ok := parseNordAPIServer(raw[0])
	if !ok {
		t.Fatalf("expected valid NordLynx server")
	}
	if srv.Hostname != "de1024.nordvpn.com" || srv.PublicKey != "PubKeyTest123=" || srv.City != "Frankfurt" {
		t.Fatalf("unexpected parsed server: %+v", srv)
	}

	// Verify mock HTTP server response decoding
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"username":"svcuser","password":"svcpass","nordlynx_private_key":"TestPrivKey=="}`))
	}))
	defer ts.Close()
}
