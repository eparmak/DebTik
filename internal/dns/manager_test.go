package dns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSListenAddresses(t *testing.T) {
	tempDir := t.TempDir()
	origConf := DnsmasqDNSConf
	origStore := SettingsStorePath
	DnsmasqDNSConf = filepath.Join(tempDir, "debtik_dns.conf")
	SettingsStorePath = filepath.Join(tempDir, "settings.json")
	defer func() {
		DnsmasqDNSConf = origConf
		SettingsStorePath = origStore
	}()

	m := NewManager()

	// 1. With specific Listen Addresses
	err := m.SaveSettings(DNSSettings{
		Servers:             []string{"1.1.1.1"},
		AllowRemoteRequests: true,
		ListenAddresses:     []string{"192.168.130.1", "192.168.131.1"},
		CacheSize:           2048,
	})
	if err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	content, err := os.ReadFile(DnsmasqDNSConf)
	if err != nil {
		t.Fatalf("failed to read conf: %v", err)
	}
	confStr := string(content)

	if !strings.Contains(confStr, "listen-address=192.168.130.1") {
		t.Errorf("expected listen-address=192.168.130.1 in conf")
	}
	if !strings.Contains(confStr, "listen-address=192.168.131.1") {
		t.Errorf("expected listen-address=192.168.131.1 in conf")
	}
	if !strings.Contains(confStr, "listen-address=127.0.0.1") {
		t.Errorf("expected listen-address=127.0.0.1 (loopback) to be automatically included")
	}

	// 2. Empty Listen Addresses with AllowRemoteRequests=true -> should NOT restrict listen-address
	err = m.SaveSettings(DNSSettings{
		Servers:             []string{"1.1.1.1"},
		AllowRemoteRequests: true,
		ListenAddresses:     []string{},
		CacheSize:           2048,
	})
	if err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	content, err = os.ReadFile(DnsmasqDNSConf)
	if err != nil {
		t.Fatalf("failed to read conf: %v", err)
	}
	confStr = string(content)

	if strings.Contains(confStr, "listen-address=") {
		t.Errorf("expected no listen-address restrictions when ListenAddresses is empty and AllowRemoteRequests is true")
	}

	// 3. Invalid IP validation
	err = m.SaveSettings(DNSSettings{
		Servers:             []string{"1.1.1.1"},
		AllowRemoteRequests: true,
		ListenAddresses:     []string{"invalid-ip"},
		CacheSize:           2048,
	})
	if err == nil {
		t.Errorf("expected error for invalid listen address")
	}
}
