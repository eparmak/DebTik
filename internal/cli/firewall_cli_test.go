package cli

import (
	"strings"
	"testing"

	"debtik/internal/auth"
	"debtik/internal/firewall"
)

func TestFirewallCLI_FilterCRUD(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	for _, r := range fwMgr.ListFilterRules() {
		_ = fwMgr.DeleteFilterRule(r.ID)
	}
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// 1. Add filter rule
	out, _ := exec.Execute("/ip firewall filter add chain=input action=accept protocol=tcp dst-port=80 comment=test-http", admin)
	if !strings.Contains(out, "added") {
		t.Fatalf("expected rule added, got: %s", out)
	}

	// 2. Print should show # and ID
	out, _ = exec.Execute("/ip firewall filter print", admin)
	if !strings.Contains(out, "0") || !strings.Contains(out, "filter-") || !strings.Contains(out, "test-http") {
		t.Fatalf("expected # and ID in print, got: %s", out)
	}

	// 3. Set rule by index 0
	out, _ = exec.Execute("/ip firewall filter set 0 comment=updated-http dst-port=8080", admin)
	if !strings.Contains(out, "updated") {
		t.Fatalf("expected rule updated, got: %s", out)
	}

	// 4. Verify update
	out, _ = exec.Execute("/ip firewall filter print", admin)
	if !strings.Contains(out, "updated-http") || !strings.Contains(out, "8080") {
		t.Fatalf("expected updated comment and port, got: %s", out)
	}

	// 5. Disable by index 0
	out, _ = exec.Execute("/ip firewall filter disable 0", admin)
	if !strings.Contains(out, "disabled") {
		t.Fatalf("expected rule disabled, got: %s", out)
	}

	// 6. Enable by index 0
	out, _ = exec.Execute("/ip firewall filter enable 0", admin)
	if !strings.Contains(out, "enabled") {
		t.Fatalf("expected rule enabled, got: %s", out)
	}

	// 7. Remove by index 0
	out, _ = exec.Execute("/ip firewall filter remove 0", admin)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected rule removed, got: %s", out)
	}

	// 8. Print should be empty of this rule
	out, _ = exec.Execute("/ip firewall filter print", admin)
	if strings.Contains(out, "updated-http") {
		t.Fatalf("expected rule to be removed, got: %s", out)
	}
}

func TestFirewallCLI_NATAndMangleCRUD(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	for _, r := range fwMgr.ListNATRules() {
		_ = fwMgr.DeleteNATRule(r.ID)
	}
	for _, r := range fwMgr.ListMangleRules() {
		_ = fwMgr.DeleteMangleRule(r.ID)
	}
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// 1. NAT Add
	out, _ := exec.Execute("/ip firewall nat add chain=srcnat action=masquerade out-interface=eth0 comment=nat-out", admin)
	if !strings.Contains(out, "added") {
		t.Fatalf("expected NAT rule added, got: %s", out)
	}

	// 2. NAT Print
	out, _ = exec.Execute("/ip firewall nat print", admin)
	if !strings.Contains(out, "0") || !strings.Contains(out, "nat-") || !strings.Contains(out, "eth0") {
		t.Fatalf("expected # and ID in NAT print, got: %s", out)
	}

	// 3. NAT Set by index 0
	out, _ = exec.Execute("/ip firewall nat set 0 comment=nat-updated out-interface=eth1", admin)
	if !strings.Contains(out, "updated") {
		t.Fatalf("expected NAT rule updated, got: %s", out)
	}

	// 4. NAT Remove by index 0
	out, _ = exec.Execute("/ip firewall nat remove 0", admin)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected NAT rule removed, got: %s", out)
	}

	// 5. Mangle Add
	out, _ = exec.Execute("/ip firewall mangle add chain=prerouting action=mark-routing new-routing-mark=to_wan2 comment=mangle-test", admin)
	if !strings.Contains(out, "added") {
		t.Fatalf("expected mangle rule added, got: %s", out)
	}

	// 6. Mangle Print
	out, _ = exec.Execute("/ip firewall mangle print", admin)
	if !strings.Contains(out, "0") || !strings.Contains(out, "mangle-") || !strings.Contains(out, "mangle-test") {
		t.Fatalf("expected # and ID in mangle print, got: %s", out)
	}

	// 7. Mangle Set by index 0
	out, _ = exec.Execute("/ip firewall mangle set 0 comment=mangle-updated", admin)
	if !strings.Contains(out, "updated") {
		t.Fatalf("expected mangle rule updated, got: %s", out)
	}

	// 8. Mangle Remove
	out, _ = exec.Execute("/ip firewall mangle remove 0", admin)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected mangle rule removed, got: %s", out)
	}
}

func TestFirewallCLI_AddressListCRUD(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	for _, r := range fwMgr.ListAddressLists() {
		_ = fwMgr.DeleteAddressListEntry(r.ID)
	}
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// 1. Add
	out, _ := exec.Execute("/ip firewall address-list add list=blacklist address=1.2.3.4/32 comment=bad-ip", admin)
	if !strings.Contains(out, "Added") {
		t.Fatalf("expected address list added, got: %s", out)
	}

	// 2. Print
	out, _ = exec.Execute("/ip firewall address-list print", admin)
	if !strings.Contains(out, "0") || !strings.Contains(out, "addrlist-") || !strings.Contains(out, "blacklist") {
		t.Fatalf("expected # and ID in addrlist print, got: %s", out)
	}

	// 3. Set
	out, _ = exec.Execute("/ip firewall address-list set 0 comment=updated-bad-ip", admin)
	if !strings.Contains(out, "updated") {
		t.Fatalf("expected address list updated, got: %s", out)
	}

	// 4. Disable
	out, _ = exec.Execute("/ip firewall address-list disable 0", admin)
	if !strings.Contains(out, "disabled") {
		t.Fatalf("expected disabled, got: %s", out)
	}

	// 5. Enable
	out, _ = exec.Execute("/ip firewall address-list enable 0", admin)
	if !strings.Contains(out, "enabled") {
		t.Fatalf("expected enabled, got: %s", out)
	}

	// 6. Remove
	out, _ = exec.Execute("/ip firewall address-list remove 0", admin)
	if !strings.Contains(out, "removed") {
		t.Fatalf("expected removed, got: %s", out)
	}
}

func TestFirewallCLI_Move(t *testing.T) {
	t.Setenv("DEBTIK_FIREWALL_DIR", t.TempDir())
	t.Setenv("DEBTIK_NO_IPTABLES_APPLY", "1")
	fwMgr := firewall.NewFirewallManager()
	for _, r := range fwMgr.ListFilterRules() {
		_ = fwMgr.DeleteFilterRule(r.ID)
	}
	exec := &Executor{
		fwMgr: fwMgr,
	}
	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// Add 3 filter rules
	exec.Execute("/ip firewall filter add chain=forward action=accept protocol=tcp dst-port=80 comment=rule-A", admin)
	exec.Execute("/ip firewall filter add chain=forward action=accept protocol=tcp dst-port=443 comment=rule-B", admin)
	exec.Execute("/ip firewall filter add chain=forward action=drop comment=rule-C", admin)

	// Move rule 0 down
	out, _ := exec.Execute("/ip firewall filter move 0 down", admin)
	if !strings.Contains(out, "moved") {
		t.Fatalf("expected rule moved, got: %s", out)
	}

	// Move rule 0 to position 2
	out, _ = exec.Execute("/ip firewall filter move 0 destination=2", admin)
	if !strings.Contains(out, "moved") {
		t.Fatalf("expected rule moved to position 2, got: %s", out)
	}
}
