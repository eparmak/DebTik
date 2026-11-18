package bonding

// BondInstance represents a Linux network bond interface configuration and state.
type BondInstance struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`              // e.g. "bond0"
	Mode           string            `json:"mode"`              // "802.3ad", "balance-rr", "active-backup", "balance-xor", "broadcast", "balance-tlb", "balance-alb"
	Slaves         []string          `json:"slaves"`            // Member interfaces, e.g. ["eth1", "eth2"]
	Primary        string            `json:"primary,omitempty"` // Primary slave interface name (for active-backup)
	LacpRate       string            `json:"lacp_rate,omitempty"` // "slow" (30s) or "fast" (1s)
	XmitHashPolicy string            `json:"xmit_hash_policy,omitempty"` // "layer2", "layer2+3", "layer3+4", "encap2+3", "encap3+4"
	Miimon         int               `json:"miimon"`            // MII link monitoring interval in ms (default 100)
	Updelay        int               `json:"updelay"`           // Up delay in ms (default 0)
	Downdelay      int               `json:"downdelay"`         // Down delay in ms (default 0)
	MTU            int               `json:"mtu"`               // Default 1500
	MACAddress     string            `json:"mac_address,omitempty"`
	Comment        string            `json:"comment,omitempty"`
	Disabled       bool              `json:"disabled"`
	Running        bool              `json:"running"`           // True if interface is UP & active
	SlavesCount    int               `json:"slaves_count"`
	ActiveSlave    string            `json:"active_slave,omitempty"`
	MiiStatus      string            `json:"mii_status,omitempty"` // "up", "down"
	AggregatorID   int               `json:"aggregator_id,omitempty"`
	PartnerMAC     string            `json:"partner_mac,omitempty"`
	IPAddresses    []string          `json:"ip_addresses,omitempty"`
	RxPackets      uint64            `json:"rx_packets"`
	TxPackets      uint64            `json:"tx_packets"`
	RxBytes        uint64            `json:"rx_bytes"`
	TxBytes        uint64            `json:"tx_bytes"`
	RxHuman        string            `json:"rx_human,omitempty"`
	TxHuman        string            `json:"tx_human,omitempty"`
	SlavesDetail   []BondSlaveDetail `json:"slaves_detail,omitempty"`
}

// BondSlaveDetail holds real-time status for an interface enslaved to a bond.
type BondSlaveDetail struct {
	Interface        string `json:"interface"`
	MiiStatus        string `json:"mii_status"` // "up", "down"
	Speed            string `json:"speed,omitempty"`
	Duplex           string `json:"duplex,omitempty"`
	LinkFailureCount int    `json:"link_failure_count"`
	PermanentHWAddr  string `json:"permanent_hw_addr,omitempty"`
	AggregatorID     int    `json:"aggregator_id,omitempty"`
	State            string `json:"state,omitempty"` // "active", "backup", etc.
}

// CreateBondRequest is payload for creating a new Bond interface.
type CreateBondRequest struct {
	Name           string   `json:"name"`
	Mode           string   `json:"mode"`
	Slaves         []string `json:"slaves"`
	Primary        string   `json:"primary,omitempty"`
	LacpRate       string   `json:"lacp_rate,omitempty"`
	XmitHashPolicy string   `json:"xmit_hash_policy,omitempty"`
	Miimon         int      `json:"miimon"`
	Updelay        int      `json:"updelay"`
	Downdelay      int      `json:"downdelay"`
	MTU            int      `json:"mtu"`
	MACAddress     string   `json:"mac_address,omitempty"`
	Comment        string   `json:"comment,omitempty"`
	Disabled       bool     `json:"disabled"`
}

// UpdateBondRequest is payload for updating an existing Bond interface.
type UpdateBondRequest struct {
	Mode           string   `json:"mode,omitempty"`
	Slaves         []string `json:"slaves"`
	Primary        string   `json:"primary,omitempty"`
	LacpRate       string   `json:"lacp_rate,omitempty"`
	XmitHashPolicy string   `json:"xmit_hash_policy,omitempty"`
	Miimon         int      `json:"miimon"`
	Updelay        int      `json:"updelay"`
	Downdelay      int      `json:"downdelay"`
	MTU            int      `json:"mtu"`
	MACAddress     string   `json:"mac_address,omitempty"`
	Comment        string   `json:"comment,omitempty"`
	Disabled       bool     `json:"disabled"`
}

// BondConfigStore represents JSON storage structure.
type BondConfigStore struct {
	Bonds []*BondInstance `json:"bonds"`
}
