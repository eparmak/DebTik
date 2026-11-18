package cli

import (
	"os"
	"strings"
	"testing"

	"debtik/internal/auth"
	"debtik/internal/firewall"
)

func TestExport_FullAndSubsections(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// Add test firewall rules
	exec.Execute("/ip firewall filter add chain=input action=accept protocol=tcp dst-port=80 comment=web-traffic", admin)
	exec.Execute("/ip firewall nat add chain=srcnat action=masquerade out-interface=eth0", admin)
	exec.Execute("/ip firewall address-list add list=allowed-hosts address=192.168.1.50 comment=office-pc", admin)

	// Test 1: Full export
	out, _ := exec.Execute("/export", admin)
	if !strings.Contains(out, "by DebTik") {
		t.Fatalf("expected header in export, got: %s", out)
	}
	if !strings.Contains(out, "/ip firewall filter") || !strings.Contains(out, "web-traffic") {
		t.Fatalf("expected filter rule in full export, got: %s", out)
	}
	if !strings.Contains(out, "/ip firewall nat") || !strings.Contains(out, "action=masquerade") {
		t.Fatalf("expected NAT rule in full export, got: %s", out)
	}
	if !strings.Contains(out, "/ip firewall address-list") || !strings.Contains(out, "allowed-hosts") {
		t.Fatalf("expected address-list entry in full export, got: %s", out)
	}

	// Test 2: Sub-section export
	fwExport, _ := exec.Execute("/ip firewall export", admin)
	if !strings.Contains(fwExport, "/ip firewall filter") || !strings.Contains(fwExport, "web-traffic") {
		t.Fatalf("expected filter rule in firewall export, got: %s", fwExport)
	}
}

func TestExport_FileAndImport(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	tmpFile := "/tmp/debtik_test_backup.rsc"
	defer os.Remove(tmpFile)

	fwMgr := firewall.NewFirewallManager()
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// Add rule and export to file
	exec.Execute("/ip firewall filter add chain=forward action=drop comment=block-bad", admin)

	out, _ := exec.Execute("/export file="+tmpFile, admin)
	if !strings.Contains(out, "Configuration exported to") {
		t.Fatalf("expected successful export to file, got: %s", out)
	}

	data, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("failed to read exported file: %v", err)
	}
	if !strings.Contains(string(data), "block-bad") {
		t.Fatalf("file content missing exported rule: %s", string(data))
	}

	// Clear rules
	exec.Execute("/ip firewall filter remove 0", admin)

	// Import file
	impOut, _ := exec.Execute("/import file="+tmpFile, admin)
	if !strings.Contains(impOut, "Script file loaded and executed successfully") {
		t.Fatalf("expected successful import, got: %s", impOut)
	}

	// Verify rule restored
	rules := fwMgr.ListFilterRules()
	found := false
	for _, r := range rules {
		if r.Comment == "block-bad" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected restored rule after import, rules: %+v", rules)
	}
}

func TestExport_Permissions(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	exec := &Executor{
		fwMgr: fwMgr,
	}
	viewer := &auth.PublicUser{Username: "viewer", Role: auth.RoleRead}

	// Viewer can do inline export
	out, _ := exec.Execute("/export", viewer)
	if !strings.Contains(out, "by DebTik") {
		t.Fatalf("viewer should be able to view inline export, got: %s", out)
	}

	// Viewer cannot export to file
	out, _ = exec.Execute("/export file=/tmp/forbidden.rsc", viewer)
	if !strings.Contains(out, "Permission denied") {
		t.Fatalf("viewer should not be able to write export files, got: %s", out)
	}

	// Viewer cannot import
	out, _ = exec.Execute("/import file=/tmp/forbidden.rsc", viewer)
	if !strings.Contains(out, "Permission denied") {
		t.Fatalf("viewer should not be able to import, got: %s", out)
	}
}
