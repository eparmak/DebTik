package cli

import (
	"strings"
	"testing"

	"debtik/internal/auth"
	"debtik/internal/bonding"
)

func TestBondingCLICommands(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("DEBTIK_BOND_CONFIG", tmpDir+"/bonding.json")

	bondMgr := bonding.NewBondingManager()
	e := &Executor{
		bondMgr: bondMgr,
	}

	admin := &auth.PublicUser{Role: auth.RoleFull}
	viewer := &auth.PublicUser{Role: auth.RoleRead}

	// 1. Initial print
	out, _ := e.Execute("/interface bonding print", admin)
	if !strings.Contains(out, "NAME") || !strings.Contains(out, "MODE") {
		t.Fatalf("expected header with NAME and MODE, got:\n%s", out)
	}

	// 2. Viewer cannot add bond
	out, _ = e.Execute("/interface bonding add name=testbond0 mode=802.3ad", viewer)
	if !strings.Contains(out, "Permission denied") {
		t.Fatalf("expected permission denied for viewer, got:\n%s", out)
	}

	// 3. Add bond
	out, _ = e.Execute("/interface bonding add name=testbond0 mode=802.3ad comment=\"LACP link\"", admin)
	if !strings.Contains(out, "created") {
		t.Fatalf("expected 'created', got:\n%s", out)
	}

	// 4. Print after add
	out, _ = e.Execute("/interface bonding print", admin)
	if !strings.Contains(out, "testbond0") || !strings.Contains(out, "802.3ad") {
		t.Fatalf("expected testbond0 in table, got:\n%s", out)
	}

	// 5. Disable
	out, _ = e.Execute("/interface bonding disable testbond0", admin)
	if !strings.Contains(out, "disabled") {
		t.Fatalf("expected 'disabled', got:\n%s", out)
	}
	out, _ = e.Execute("/interface bonding print", admin)
	if !strings.Contains(out, "X") {
		t.Fatalf("expected flag X for disabled bond, got:\n%s", out)
	}

	// 6. Enable
	out, _ = e.Execute("/interface bonding enable testbond0", admin)
	if !strings.Contains(out, "enabled") {
		t.Fatalf("expected 'enabled', got:\n%s", out)
	}

	// 7. Remove
	out, _ = e.Execute("/interface bonding remove testbond0", admin)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected 'removed', got:\n%s", out)
	}
	out, _ = e.Execute("/interface bonding print", admin)
	if strings.Contains(out, "testbond0") {
		t.Fatalf("expected testbond0 to be removed, got:\n%s", out)
	}
}
