package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"debtik/internal/auth"
	"debtik/internal/dhcp"
	"debtik/internal/dns"
	"debtik/internal/webfilter"
)

func TestFeaturesAuditCLI(t *testing.T) {
	tmpDir := t.TempDir()
	origConfig := webfilter.ConfigFile
	webfilter.ConfigFile = filepath.Join(tmpDir, "wf_config.json")
	defer func() { webfilter.ConfigFile = origConfig }()

	binDir := t.TempDir()
	dummyScript := []byte("#!/bin/sh\nexit 0\n")
	_ = os.WriteFile(filepath.Join(binDir, "systemctl"), dummyScript, 0755)
	_ = os.WriteFile(filepath.Join(binDir, "dnsmasq"), dummyScript, 0755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	dnsMgr := dns.NewManager()
	dhcpServMgr := dhcp.NewServerManager()
	e := NewExecutor(nil, nil, nil, nil, nil, nil, dhcpServMgr, dnsMgr, nil, nil, nil, nil, nil, nil, nil, nil, nil)

	admin := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}
	viewer := &auth.PublicUser{Username: "viewer", Role: auth.RoleRead}

	t.Run("WebFilter CLI", func(t *testing.T) {
		// 1. Status / print
		out, _ := e.Execute("/ip webfilter print", admin)
		if !strings.Contains(out, "Web Filter Engine:") {
			t.Fatalf("expected web filter print output, got: %s", out)
		}

		// 2. Set settings with enabled=no so it doesn't try to bind the live UDP 5354
		out, _ = e.Execute("/ip webfilter set enabled=no blocked-action=nxdomain safe-search=yes block-doh=yes", admin)
		if !strings.Contains(out, "Web filter settings updated") {
			t.Fatalf("expected settings updated, got: %s", out)
		}

		// 3. Viewer permission denied
		out, _ = e.Execute("/ip webfilter enable", viewer)
		if !strings.Contains(out, "Permission denied") {
			t.Fatalf("expected permission denied for viewer, got: %s", out)
		}

		// 4. Policy CRUD
		out, _ = e.Execute("/ip webfilter policy add name=StudentPolicy priority=20 targets=192.168.10.0/24 categories=adult,gambling comment=TestPolicy", admin)
		if !strings.Contains(out, "StudentPolicy") || !strings.Contains(out, "created") {
			t.Fatalf("expected policy created, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter policy print", admin)
		if !strings.Contains(out, "StudentPolicy") {
			t.Fatalf("expected StudentPolicy in print output, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter policy set StudentPolicy priority=25 comment=UpdatedComment", admin)
		if !strings.Contains(out, "updated") {
			t.Fatalf("expected policy updated, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter policy disable StudentPolicy", admin)
		if !strings.Contains(out, "disabled") {
			t.Fatalf("expected policy disabled, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter policy remove StudentPolicy", admin)
		if !strings.Contains(out, "removed") {
			t.Fatalf("expected policy removed, got: %s", out)
		}

		// 5. Custom Rule CRUD
		out, _ = e.Execute("/ip webfilter rule add domain=blocked-site.com type=block comment=BlockedForAudit", admin)
		if !strings.Contains(out, "blocked-site.com") || !strings.Contains(out, "added") {
			t.Fatalf("expected custom rule added, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter rule print", admin)
		if !strings.Contains(out, "blocked-site.com") {
			t.Fatalf("expected blocked-site.com in rule print, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter rule set blocked-site.com type=allow comment=AllowedNow", admin)
		if !strings.Contains(out, "updated") {
			t.Fatalf("expected custom rule updated, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter rule disable blocked-site.com", admin)
		if !strings.Contains(out, "disabled") {
			t.Fatalf("expected custom rule disabled, got: %s", out)
		}

		out, _ = e.Execute("/ip webfilter rule remove blocked-site.com", admin)
		if !strings.Contains(out, "removed") {
			t.Fatalf("expected custom rule removed, got: %s", out)
		}

		// 6. Root alias /webfilter
		out, _ = e.Execute("/webfilter print", admin)
		if !strings.Contains(out, "Web Filter Engine:") {
			t.Fatalf("expected /webfilter print output, got: %s", out)
		}
	})

	t.Run("DNS Static CLI Enhanced", func(t *testing.T) {
		// Add with type, comment, disabled
		out, _ := e.Execute("/ip dns static add name=srv1.local address=10.0.0.50 type=A ttl=600 comment=TestServer", admin)
		if !strings.Contains(out, "added") {
			t.Fatalf("expected DNS static added, got: %s", out)
		}

		// Print
		out, _ = e.Execute("/ip dns static print", admin)
		if !strings.Contains(out, "srv1.local") || !strings.Contains(out, "10.0.0.50") {
			t.Fatalf("expected srv1.local in dns static print, got: %s", out)
		}

		// Set
		out, _ = e.Execute("/ip dns static set srv1.local address=10.0.0.51 ttl=1200 comment=UpdatedServer", admin)
		if !strings.Contains(out, "updated") {
			t.Fatalf("expected DNS static updated, got: %s", out)
		}

		// Disable / Enable
		out, _ = e.Execute("/ip dns static disable srv1.local", admin)
		if !strings.Contains(out, "disabled") {
			t.Fatalf("expected DNS static disabled, got: %s", out)
		}

		out, _ = e.Execute("/ip dns static enable srv1.local", admin)
		if !strings.Contains(out, "enabled") {
			t.Fatalf("expected DNS static enabled, got: %s", out)
		}

		// Remove
		out, _ = e.Execute("/ip dns static remove srv1.local", admin)
		if !strings.Contains(out, "removed") {
			t.Fatalf("expected DNS static removed, got: %s", out)
		}
	})

	t.Run("DHCP Server Options and Static Leases", func(t *testing.T) {
		// Option add, print, remove
		out, _ := e.Execute("/ip dhcp-server option add name=tftp-server code=66 value=192.168.1.10 comment=PXE", admin)
		if !strings.Contains(out, "added") {
			t.Fatalf("expected option added, got: %s", out)
		}

		out, _ = e.Execute("/ip dhcp-server option print", admin)
		if !strings.Contains(out, "tftp-server") || !strings.Contains(out, "66") {
			t.Fatalf("expected tftp-server in options print, got: %s", out)
		}

		out, _ = e.Execute("/ip dhcp-server option remove tftp-server", admin)
		if !strings.Contains(out, "removed") {
			t.Fatalf("expected option removed, got: %s", out)
		}

		// Lease add
		out, _ = e.Execute("/ip dhcp-server lease add address=192.168.1.200 mac-address=00:11:22:33:44:55 hostname=printer comment=OfficePrinter", admin)
		if !strings.Contains(out, "added") {
			t.Fatalf("expected lease added, got: %s", out)
		}

		out, _ = e.Execute("/ip dhcp-server lease print", admin)
		if !strings.Contains(out, "192.168.1.200") {
			t.Fatalf("expected 192.168.1.200 in lease print, got: %s", out)
		}

		out, _ = e.Execute("/ip dhcp-server lease remove 192.168.1.200", admin)
		if !strings.Contains(out, "removed") {
			t.Fatalf("expected lease removed, got: %s", out)
		}
	})

	t.Run("Completer Tab Completion for New Features", func(t *testing.T) {
		mock := &mockTerminalWriter{}
		c := NewCompleter(mock, e)

		// Test /interface bonding autocompletion
		newLine, _, ok := c.Callback("/interface bo", 13, '\t')
		if !ok || !strings.Contains(newLine, "bonding") {
			t.Fatalf("expected /interface bonding tab completion, got: %s (ok=%v)", newLine, ok)
		}

		// Test /ip webfilter autocompletion
		newLine, _, ok = c.Callback("/ip web", 7, '\t')
		if !ok || !strings.Contains(newLine, "webfilter") {
			t.Fatalf("expected /ip webfilter tab completion, got: %s (ok=%v)", newLine, ok)
		}

		// Test /system backup autocompletion
		newLine, _, ok = c.Callback("/system bac", 11, '\t')
		if !ok || !strings.Contains(newLine, "backup") {
			t.Fatalf("expected /system backup tab completion, got: %s (ok=%v)", newLine, ok)
		}
	})
}
