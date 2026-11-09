package aerohub

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAeroHUBCompressionConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aerohub.json")

	mgr := NewManagerWithPath(path, nil)
	cfg := mgr.Config()
	if cfg.Compression {
		t.Fatalf("expected default compression to be false, got true")
	}

	cfg.Endpoint = "vpn.example.com"
	cfg.ControlURL = "https://router.example.com:4443"
	cfg.Compression = true

	if err := mgr.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	updated := mgr.Config()
	if !updated.Compression {
		t.Fatalf("expected updated compression to be true")
	}

	// Verify persistence
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read persisted file: %v", err)
	}
	var state diskState
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatalf("failed to unmarshal state: %v", err)
	}
	if !state.Config.Compression {
		t.Fatalf("persisted config compression is false")
	}

	// Reload manager from disk
	mgr2 := NewManagerWithPath(path, nil)
	if !mgr2.Config().Compression {
		t.Fatalf("reloaded manager compression is false")
	}
}

func TestAeroHUBClientProfileCompression(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aerohub.json")

	mgr := NewManagerWithPath(path, nil)
	cfg := mgr.Config()
	cfg.Endpoint = "vpn.example.com"
	cfg.ControlURL = "https://router.example.com:4443"
	cfg.Compression = true
	if err := mgr.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	client := Client{
		ID:            "testclient123",
		Name:          "Alice",
		Interface:     "aehub0",
		ServerAddress: "10.230.0.1/32",
		ClientAddress: "10.230.0.2/32",
		ListenPort:    53000,
		PublicKey:     "pub1",
		PeerPublicKey: "pub2",
		PSK:           "psk123",
		PrivateKey:    "priv123",
		ClientToken:   "token123",
	}

	mgr.mu.Lock()
	mgr.clients[client.ID] = client
	profile := mgr.profileLocked(client)
	mgr.mu.Unlock()

	if !profile.Compression {
		t.Fatalf("expected profile compression to be true, got false")
	}

	// Serialize and deserialize profile
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}

	var decoded ClientProfile
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal profile: %v", err)
	}

	if !decoded.Compression {
		t.Fatalf("expected decoded profile compression to be true, got false")
	}
}
