package webfilter

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestFilterCategoryPrecedesSafeSearch(t *testing.T) {
	m := &Manager{settings: WebFilterSettings{SafeSearch: true, BlockedAction: "nxdomain"}, trie: NewDomainTrie(), recentBlocks: NewRecentBlockCache(), policies: []Policy{{Enabled: true, Targets: []string{"*"}, BlockedCategories: []string{"streaming"}}}}
	m.trie.Insert("youtube.com", "other")
	m.trie.Insert("youtube.com", "streaming")
	name, _ := dnsmessage.NewName("www.youtube.com.")
	req := dnsmessage.Message{Header: dnsmessage.Header{ID: 12, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, _ := req.Pack()
	var response dnsmessage.Message
	if err := response.Unpack(NewDNSServer(m).handleQuery(raw, &net.UDPAddr{IP: net.ParseIP("192.168.1.3"), Port: 1000}, "udp")); err != nil {
		t.Fatal(err)
	}
	if response.Header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected blocked response; got %v", response.Header.RCode)
	}
}

func TestUpstreamFailureReturnsServfail(t *testing.T) {
	m := &Manager{settings: WebFilterSettings{UpstreamDNS: "invalid-address"}}
	name, _ := dnsmessage.NewName("example.com.")
	req := dnsmessage.Message{Header: dnsmessage.Header{ID: 123}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, _ := req.Pack()
	var response dnsmessage.Message
	if err := response.Unpack(NewDNSServer(m).forwardUpstream(raw, "udp")); err != nil {
		t.Fatal(err)
	}
	if !response.Header.Response || response.Header.ID != 123 || response.Header.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("unexpected response: %+v", response.Header)
	}
}

func TestFirewallScopesAndBypass(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "commands")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$WF_TEST_LOG\"\ncase \" $* \" in *' -D '*|*' -C '*) exit 1;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("WF_TEST_LOG", logFile)
	err := ApplyFirewallRules(WebFilterSettings{Enabled: true, BlockDoH: true, InterceptSubnets: []string{"192.168.10.0/24"}, BypassIPs: []string{"192.168.10.7"}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	commands := string(data)
	if !strings.Contains(commands, "-A DEBTIK_WF_FORWARD -s 192.168.10.7 -j RETURN") || !strings.Contains(commands, "-A DEBTIK_WF_FORWARD -s 192.168.10.0/24 -p tcp --dport 853 -j REJECT") {
		t.Fatalf("missing scoped firewall rules:\n%s", commands)
	}
	if strings.Contains(commands, "-A DEBTIK_WF_FORWARD -p tcp") {
		t.Fatalf("unexpected global rule:\n%s", commands)
	}
}

func TestFirewallApplyReportsErrors(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\necho simulated-failure >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err := ApplyFirewallRules(WebFilterSettings{Enabled: true}); err == nil || !strings.Contains(err.Error(), "simulated-failure") {
		t.Fatalf("expected firewall error, got %v", err)
	}
}

func TestUDPReplyUsesDestinationAddress(t *testing.T) {
	probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	m := &Manager{settings: WebFilterSettings{SafeSearch: true}, trie: NewDomainTrie(), recentBlocks: NewRecentBlockCache()}
	server := NewDNSServer(m)
	if err := server.Start(port); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	name, _ := dnsmessage.NewName("www.google.com.")
	req := dnsmessage.Message{Header: dnsmessage.Header{ID: 123}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, _ := req.Pack()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port}
	if _, err := conn.WriteToUDP(raw, target); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	_, addr, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !addr.IP.Equal(target.IP) {
		t.Fatalf("response from %v, expected %v", addr.IP, target.IP)
	}
}

func TestFilterGamingRemovesGamblingDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gaming.txt")
	if err := os.WriteFile(path, []byte("bet365.com\nwww.bet365.com\nsteamcommunity.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	n, err := filterOverlappingDomains(path, []string{"bet365.com"})
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || string(content) != "steamcommunity.com\n" {
		t.Fatalf("count %d, got %q", n, content)
	}
}
