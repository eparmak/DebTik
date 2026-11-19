package neighbor

import (
	"time"
)

// NeighborSettings represents discovery protocol settings (/ip neighbor discovery-settings)
type NeighborSettings struct {
	Enabled               bool     `json:"enabled"`
	Protocols             []string `json:"protocols"`               // "lldp", "cdp"
	LLDPEnabled           bool     `json:"lldp_enabled"`
	CDPEnabled            bool     `json:"cdp_enabled"`
	ReceiveOnly           bool     `json:"receive_only"`
	DiscoverInterfaceList string   `json:"discover_interface_list"` // "all" or specific pattern
}

// Neighbor represents a discovered remote device
type Neighbor struct {
	ID                string   `json:"id"`
	Interface         string   `json:"interface"`          // Local interface (e.g. eth0)
	Protocol          string   `json:"protocol"`           // LLDP, CDP, etc.
	ChassisID         string   `json:"chassis_id"`         // Remote chassis MAC / identifier
	SystemName        string   `json:"system_name"`        // Remote host name
	SystemDescription string   `json:"system_description"` // Remote software / hardware description
	PortID            string   `json:"port_id"`            // Remote port name (e.g. Gi0/1)
	PortDescription   string   `json:"port_description"`   // Remote port description
	ManagementIP      string   `json:"management_ip"`      // Remote IP
	Capabilities      []string `json:"capabilities"`       // Bridge, Router, Station, etc.
	Age               string   `json:"age"`                // Age / TTL
	DiscoveredAt      string   `json:"discovered_at"`
}

// NeighborSummary provides status metrics
type NeighborSummary struct {
	TotalDiscovered int               `json:"total_discovered"`
	Enabled         bool              `json:"enabled"`
	Protocols       []string          `json:"protocols"`
	LLDPCount       int               `json:"lldp_count"`
	CDPCount        int               `json:"cdp_count"`
	LastRefresh     time.Time         `json:"last_refresh"`
	Settings        NeighborSettings  `json:"settings"`
}
