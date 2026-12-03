package api

import "testing"

func TestLogPackageAndCategoryClassification(t *testing.T) {
	cases := []struct {
		unit      string
		ident     string
		transport string
		msg       string
		wantPkg   string
		wantCat   string
	}{
		{"bird.service", "bird", "syslog", "BGP session to 10.0.0.2 established", "bird", "routing"},
		{"bird2.service", "", "syslog", "OSPF neighbor 192.168.1.2 state Full", "bird", "routing"},
		{"wg-quick@wg0.service", "wg-quick", "syslog", "interface wg0 up", "wireguard", "vpn"},
		{"strongswan-starter.service", "charon", "syslog", "IKE_SA established", "strongswan", "vpn"},
		{"aerotun@tun0.service", "aerotun", "syslog", "Peer connected", "aerotun", "vpn"},
		{"ulogd2.service", "ulogd", "syslog", "IN=eth0 OUT=br0 SRC=1.2.3.4", "ulogd2", "firewall"},
		{"", "kernel", "kernel", "[UFW BLOCK] IN=eth0 OUT= MAC=00", "kernel", "firewall"},
		{"", "kernel", "kernel", "eth0: renamed from veth123", "kernel", "kernel"},
		{"dnsmasq.service", "dnsmasq", "syslog", "DHCPACK(br0) 192.168.1.50 aa:bb:cc:dd:ee:ff", "dnsmasq", "network"},
		{"systemd-networkd.service", "systemd-networkd", "syslog", "eth0: Gained carrier", "systemd-networkd", "network"},
		{"ssh.service", "sshd", "syslog", "Accepted publickey for root from 10.0.0.5", "sshd", "auth"},
		{"debtik.service", "debtik", "stdout", "API server listening on :8080", "debtik", "system"},
		{"cron.service", "CRON", "syslog", "pam_unix(cron:session): session opened", "cron", "system"},
		{"nginx.service", "nginx", "syslog", "SSL certificate renewed", "nginx", "web-proxy"},
	}

	for _, tc := range cases {
		gotPkg := normalizeLogPackage(tc.unit, tc.ident, tc.transport, tc.msg)
		if gotPkg != tc.wantPkg {
			t.Errorf("normalizeLogPackage(%q, %q, %q) = %q, want %q", tc.unit, tc.ident, tc.transport, gotPkg, tc.wantPkg)
		}
		gotCat := classifyLogCategory(gotPkg, "", tc.msg)
		if gotCat != tc.wantCat {
			t.Errorf("classifyLogCategory(%q, %q) = %q, want %q", gotPkg, tc.msg, gotCat, tc.wantCat)
		}
	}
}
