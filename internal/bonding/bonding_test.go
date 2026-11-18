package bonding

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeMode(t *testing.T) {
	tests := []struct {
		input    string
		expected string
		wantErr  bool
	}{
		{"802.3ad", "802.3ad", false},
		{"lacp", "802.3ad", false},
		{"4", "802.3ad", false},
		{"balance-rr", "balance-rr", false},
		{"0", "balance-rr", false},
		{"active-backup", "active-backup", false},
		{"1", "active-backup", false},
		{"balance-xor", "balance-xor", false},
		{"broadcast", "broadcast", false},
		{"balance-tlb", "balance-tlb", false},
		{"balance-alb", "balance-alb", false},
		{"invalid-mode", "", true},
	}

	for _, tc := range tests {
		got, err := NormalizeMode(tc.input)
		if tc.wantErr && err == nil {
			t.Errorf("NormalizeMode(%q) expected error, got nil", tc.input)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("NormalizeMode(%q) unexpected error: %v", tc.input, err)
		}
		if got != tc.expected {
			t.Errorf("NormalizeMode(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestBondConfigPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "bonding.json")
	t.Setenv("DEBTIK_BOND_CONFIG", cfgPath)

	mgr := NewBondingManager()

	// Initial list should be empty
	bonds, err := mgr.ListBonds()
	if err != nil {
		t.Fatalf("ListBonds failed: %v", err)
	}
	if len(bonds) != 0 {
		t.Fatalf("expected 0 bonds, got %d", len(bonds))
	}

	// Add bond without kernel execution (we can test struct manipulation & save/load)
	mgr.mu.Lock()
	mgr.bonds["bond-1"] = &BondInstance{
		ID:       "bond-1",
		Name:     "bond-test",
		Mode:     "802.3ad",
		Slaves:   []string{"eth1", "eth2"},
		Miimon:   100,
		MTU:      1500,
		Comment:  "Test bond",
		Disabled: false,
	}
	err = mgr.save()
	mgr.mu.Unlock()

	if err != nil {
		t.Fatalf("save() failed: %v", err)
	}

	// Read file directly to ensure it was written
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		t.Fatalf("expected file %s to exist", cfgPath)
	}

	// Create new manager instance and verify it loads the saved bond
	mgr2 := &BondingManager{
		storePath: cfgPath,
		bonds:     make(map[string]*BondInstance),
	}
	mgr2.load()

	if len(mgr2.bonds) != 1 {
		t.Fatalf("mgr2 expected 1 bond, got %d", len(mgr2.bonds))
	}
	loaded := mgr2.bonds["bond-1"]
	if loaded.Name != "bond-test" || loaded.Mode != "802.3ad" || len(loaded.Slaves) != 2 {
		t.Fatalf("unexpected loaded bond content: %+v", loaded)
	}
}
