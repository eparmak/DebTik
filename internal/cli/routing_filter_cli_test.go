package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"debtik/internal/auth"
	"debtik/internal/dynamicrouting"
)

func TestRoutingFilterCLICommands(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "dynamic.json")
	mgr := dynamicrouting.NewManager(cfgPath)
	defer os.Remove(cfgPath)

	exec := NewExecutor(
		nil, nil, nil, mgr, nil,
		nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil,
		nil, nil,
	)

	user := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// 1. Initial print - empty
	out, _ := exec.Execute("/routing filter print", user)
	if !strings.Contains(out, "CHAIN") {
		t.Fatalf("expected table header in print, got: %s", out)
	}

	// 2. Add rule shorthand: /routing filter add
	out, _ = exec.Execute(`/routing filter add chain=Internal rule="if (dst in 10.0.0.0/8) { accept; }" rule-order=10 comment="Internal BGP"`, user)
	if !strings.Contains(out, "Routing filter rule added to chain Internal") {
		t.Fatalf("unexpected output adding rule: %s", out)
	}

	// 3. Add second rule via /routing filter rule add
	out, _ = exec.Execute(`/routing filter rule add chain=Internal rule="reject;" rule-order=20`, user)
	if !strings.Contains(out, "Routing filter rule added to chain Internal") {
		t.Fatalf("unexpected output adding second rule: %s", out)
	}

	// 4. Print rules
	out, _ = exec.Execute("/routing filter rule print", user)
	if !strings.Contains(out, "Internal") || !strings.Contains(out, "reject;") {
		t.Fatalf("expected rules in table, got: %s", out)
	}

	// 5. Set rule
	out, _ = exec.Execute(`/routing filter rule set 0 comment="Updated Comment"`, user)
	if !strings.Contains(out, "updated") {
		t.Fatalf("expected rule updated, got: %s", out)
	}

	out, _ = exec.Execute("/routing filter rule print", user)
	if !strings.Contains(out, "Updated Comment") {
		t.Fatalf("expected updated comment in print, got: %s", out)
	}

	// 6. Disable and Enable
	out, _ = exec.Execute("/routing filter rule disable 0", user)
	if !strings.Contains(out, "disabled") {
		t.Fatalf("expected disabled output, got: %s", out)
	}
	out, _ = exec.Execute("/routing filter rule print", user)
	if !strings.Contains(out, "X") { // flag X for disabled
		t.Fatalf("expected X flag for disabled rule, got: %s", out)
	}

	out, _ = exec.Execute("/routing filter rule enable 0", user)
	if !strings.Contains(out, "enabled") {
		t.Fatalf("expected enabled output, got: %s", out)
	}

	// 7. Remove by numbers=...
	out, _ = exec.Execute("/routing filter rule remove numbers=1", user)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected rule removed, got: %s", out)
	}

	// 8. Remove shorthand: /routing filter remove 0
	out, _ = exec.Execute("/routing filter remove 0", user)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected rule removed, got: %s", out)
	}

	// 9. Community lists
	out, _ = exec.Execute("/routing filter community-list add name=TEST comms=65000:100,65000:200", user)
	if !strings.Contains(out, "added") {
		// try with communities=
		out, _ = exec.Execute("/routing filter community-list add name=TEST communities=65000:100,65000:200", user)
		if !strings.Contains(out, "added") {
			t.Fatalf("expected community list added, got: %s", out)
		}
	}
	out, _ = exec.Execute("/routing filter community-list print", user)
	if !strings.Contains(out, "TEST") || !strings.Contains(out, "65000:100") {
		t.Fatalf("expected TEST in community list table, got: %s", out)
	}
	out, _ = exec.Execute("/routing filter community-list remove 0", user)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected community list removed, got: %s", out)
	}

	// 10. AS lists
	out, _ = exec.Execute("/routing filter as-list add name=InternalAS range=65000-65500", user)
	if !strings.Contains(out, "added") {
		t.Fatalf("expected as list added, got: %s", out)
	}
	out, _ = exec.Execute("/routing filter as-list print", user)
	if !strings.Contains(out, "InternalAS") || !strings.Contains(out, "65000-65500") {
		t.Fatalf("expected InternalAS in as list table, got: %s", out)
	}
	out, _ = exec.Execute("/routing filter as-list remove 0", user)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected as list removed, got: %s", out)
	}
}
