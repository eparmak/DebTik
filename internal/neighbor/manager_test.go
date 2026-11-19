package neighbor

import (
	"testing"
)

func TestParseLLDPJSON(t *testing.T) {
	raw := []byte(`{
  "lldp": {
    "interface": [
      {
        "eth0": {
          "via": "LLDP",
          "rid": "1",
          "age": "0 day, 00:04:12",
          "chassis": {
            "name": "cisco-switch-2960.lab",
            "descr": "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M)",
            "mgmt-ip": "192.168.1.2",
            "id": {
              "type": "mac",
              "value": "00:1c:58:12:34:56"
            },
            "capability": [
              {
                "type": "Bridge",
                "enabled": true
              },
              {
                "type": "Router",
                "enabled": true
              }
            ]
          },
          "port": {
            "id": {
              "type": "ifname",
              "value": "GigabitEthernet0/24"
            },
            "descr": "Trunk Link to DebTik"
          }
        }
      },
      {
        "eth1": {
          "via": "CDPv2",
          "rid": "2",
          "age": "0 day, 00:01:05",
          "chassis": {
            "name": "core-router-cisco",
            "descr": "Cisco 3945 Integrated Services Router",
            "mgmt-ip": ["10.0.0.1"],
            "id": {
              "type": "mac",
              "value": "c4:72:95:aa:bb:cc"
            },
            "capability": [
              {
                "type": "Router",
                "enabled": true
              }
            ]
          },
          "port": {
            "id": {
              "type": "ifname",
              "value": "GigabitEthernet0/0"
            },
            "descr": "Uplink"
          }
        }
      }
    ]
  }
}`)

	neighbors := ParseLLDPJSON(raw)
	if len(neighbors) != 2 {
		t.Fatalf("expected 2 neighbors, got %d", len(neighbors))
	}

	n1 := neighbors[0]
	if n1.Interface != "eth0" || n1.Protocol != "LLDP" || n1.SystemName != "cisco-switch-2960.lab" {
		t.Fatalf("unexpected neighbor 1: %+v", n1)
	}
	if n1.ManagementIP != "192.168.1.2" || n1.PortID != "GigabitEthernet0/24" {
		t.Fatalf("unexpected port/ip on neighbor 1: %+v", n1)
	}
	if len(n1.Capabilities) != 2 || n1.Capabilities[0] != "Bridge" {
		t.Fatalf("unexpected capabilities on neighbor 1: %+v", n1.Capabilities)
	}

	n2 := neighbors[1]
	if n2.Interface != "eth1" || n2.Protocol != "CDPv2" || n2.SystemName != "core-router-cisco" {
		t.Fatalf("unexpected neighbor 2: %+v", n2)
	}
	if n2.ManagementIP != "10.0.0.1" {
		t.Fatalf("unexpected IP on neighbor 2: %q", n2.ManagementIP)
	}
}

func TestManagerSettings(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewManager(tmpDir + "/neighbor.json")
	m.lldpdPath = tmpDir + "/default_lldpd"

	s := m.GetSettings()
	if !s.Enabled || !s.LLDPEnabled || !s.CDPEnabled {
		t.Fatalf("expected defaults to be enabled: %+v", s)
	}

	s.CDPEnabled = false
	if err := m.UpdateSettings(s); err != nil {
		t.Fatalf("update settings failed: %v", err)
	}

	s2 := m.GetSettings()
	if s2.CDPEnabled {
		t.Fatal("expected CDP to be disabled")
	}
}
