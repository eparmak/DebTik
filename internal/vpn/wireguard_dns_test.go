package vpn

import (
	"testing"
)

func TestCleanEndpointWithDNS(t *testing.T) {
	tests := []struct {
		inputHost string
		inputPort int
		expHost   string
		expPort   int
	}{
		{"vpn.eparmak.eu", 51820, "vpn.eparmak.eu", 51820},
		{"vpn.eparmak.eu:51820", 0, "vpn.eparmak.eu", 51820},
		{"dynamic.dyndns.org:443", 51820, "dynamic.dyndns.org", 443},
		{"192.168.1.1", 51820, "192.168.1.1", 51820},
		{"192.168.1.1:51820", 0, "192.168.1.1", 51820},
		{"[2001:db8::1]:51820", 0, "2001:db8::1", 51820},
		{"(none)", 0, "", 0},
		{"", 0, "", 0},
	}

	for _, tc := range tests {
		gotHost, gotPort := CleanEndpoint(tc.inputHost, tc.inputPort)
		if gotHost != tc.expHost || gotPort != tc.expPort {
			t.Errorf("CleanEndpoint(%q, %d) = (%q, %d); want (%q, %d)", tc.inputHost, tc.inputPort, gotHost, gotPort, tc.expHost, tc.expPort)
		}
	}
}

func TestListPeersPreservesDNSHostnames(t *testing.T) {
	mgr := &WireGuardManager{
		interfaces: []WireGuardInterface{
			{Name: "wg0", PublicKey: "serverpubkey"},
		},
		peers: []WireGuardPeer{
			{
				Interface:       "wg0",
				Name:            "DNS-Peer",
				PublicKey:       "dnspeerkey12345",
				EndpointAddress: "vw.eparmak.eu",
				EndpointPort:    51820,
			},
			{
				Interface:       "wg0",
				Name:            "RoadWarrior-Peer",
				PublicKey:       "roadwarriorkey67890",
				EndpointAddress: "",
				EndpointPort:    0,
			},
		},
	}

	peers := mgr.ListPeers("")
	if len(peers) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(peers))
	}

	dnsPeer := peers[0]
	if dnsPeer.EndpointAddress != "vw.eparmak.eu" {
		t.Errorf("expected EndpointAddress to remain 'vw.eparmak.eu', got %q", dnsPeer.EndpointAddress)
	}
	if dnsPeer.EndpointPort != 51820 {
		t.Errorf("expected EndpointPort 51820, got %d", dnsPeer.EndpointPort)
	}

	rwPeer := peers[1]
	if rwPeer.EndpointAddress != "" {
		t.Errorf("expected empty EndpointAddress for roadwarrior before runtime handshake, got %q", rwPeer.EndpointAddress)
	}
}
