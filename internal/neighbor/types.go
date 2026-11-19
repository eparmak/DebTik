package neighbor

import (
	"time"
)

// NeighborSettings represents discovery protocol settings (/ip neighbor discovery-settings)
type NeighborSettings struct {
	Enabled               bool     `json:"enabled"`
	Protocols             []string `json:"protocols"`               // "lldp", "cdp", "mndp"
	LLDPEnabled           bool     `json:"lldp_enabled"`
	CDPEnabled            bool     `json:"cdp_enabled"`
	MNDPEnabled           bool     `json:"mndp_enabled"`
	ReceiveOnly           bool     `json:"receive_only"`
	DiscoverInterfaceList string   `json:"discover_interface_list"` // "all" or specific pattern
}

// Neighbor represents a discovered remote device
type Neighbor struct {
	ID                string    `json:"id"`
	Interface         string    `json:"interface"`          // Local interface (e.g. eth0, wgx-JB172, HomeNet)
	Protocol          string    `json:"protocol"`           // LLDP, CDP, MNDP
	ChassisID         string    `json:"chassis_id"`         // Remote chassis MAC / identifier
	SystemName        string    `json:"system_name"`        // Remote host name
	SystemDescription string    `json:"system_description"` // Remote software / hardware description
	PortID            string    `json:"port_id"`            // Remote port name (e.g. Gi0/1 or remote iface)
	PortDescription   string    `json:"port_description"`   // Remote port description
	ManagementIP      string    `json:"management_ip"`      // Remote IP
	Capabilities      []string  `json:"capabilities"`       // Bridge, Router, Station, etc.
	Board             string    `json:"board,omitempty"`    // Board / Hardware Model (MNDP)
	SoftwareID        string    `json:"software_id,omitempty"`
	Version           string    `json:"version,omitempty"`
	Age               string    `json:"age"`                // Age / TTL
	DiscoveredAt      string    `json:"discovered_at"`
	LastSeen          time.Time `json:"-"`
}

// NeighborSummary provides status metrics
type NeighborSummary struct {
	TotalDiscovered int              `json:"total_discovered"`
	Enabled         bool             `json:"enabled"`
	Protocols       []string         `json:"protocols"`
	LLDPCount       int              `json:"lldp_count"`
	CDPCount        int              `json:"cdp_count"`
	MNDPCount       int              `json:"mndp_count"`
	LastRefresh     time.Time        `json:"last_refresh"`
	Settings        NeighborSettings `json:"settings"`
}
