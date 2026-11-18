package bonding

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

const (
	DefaultBondConfigFile = "/etc/debtik/bonding.json"
)

// BondingManager manages Linux bonding interfaces, persistence, and status.
type BondingManager struct {
	mu        sync.RWMutex
	storePath string
	bonds     map[string]*BondInstance // Key: ID
}

// NewBondingManager creates a new BondingManager instance.
func NewBondingManager() *BondingManager {
	storePath := os.Getenv("DEBTIK_BOND_CONFIG")
	if storePath == "" {
		storePath = DefaultBondConfigFile
	}

	bm := &BondingManager{
		storePath: storePath,
		bonds:     make(map[string]*BondInstance),
	}
	bm.load()
	bm.SyncAll()
	return bm
}

// load loads persisted bonding configurations from disk.
func (m *BondingManager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.storePath)
	if err != nil {
		return
	}
	var store BondConfigStore
	if err := json.Unmarshal(data, &store); err != nil {
		return
	}

	for _, b := range store.Bonds {
		if b.ID == "" {
			b.ID = fmt.Sprintf("bond-%d", time.Now().UnixNano())
		}
		if b.Miimon == 0 {
			b.Miimon = 100
		}
		if b.MTU == 0 {
			b.MTU = 1500
		}
		if b.Slaves == nil {
			b.Slaves = make([]string, 0)
		}
		m.bonds[b.ID] = b
	}
}

// save persists current bonding configurations to disk.
func (m *BondingManager) save() error {
	_ = os.MkdirAll(filepath.Dir(m.storePath), 0755)

	store := BondConfigStore{
		Bonds: make([]*BondInstance, 0, len(m.bonds)),
	}
	for _, b := range m.bonds {
		copyBond := *b
		// Clear live-only fields before saving
		copyBond.Running = false
		copyBond.ActiveSlave = ""
		copyBond.MiiStatus = ""
		copyBond.AggregatorID = 0
		copyBond.PartnerMAC = ""
		copyBond.IPAddresses = nil
		copyBond.RxPackets = 0
		copyBond.TxPackets = 0
		copyBond.RxBytes = 0
		copyBond.TxBytes = 0
		copyBond.RxHuman = ""
		copyBond.TxHuman = ""
		copyBond.SlavesDetail = nil
		store.Bonds = append(store.Bonds, &copyBond)
	}

	// Sort bonds by name for deterministic file output
	sort.Slice(store.Bonds, func(i, j int) bool {
		return store.Bonds[i].Name < store.Bonds[j].Name
	})

	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal bonding config: %w", err)
	}

	tmpFile := fmt.Sprintf("%s.tmp.%d", m.storePath, time.Now().UnixNano())
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		return fmt.Errorf("failed to write bonding config tmp file: %w", err)
	}
	return os.Rename(tmpFile, m.storePath)
}

// NormalizeMode validates and canonicalizes the bond mode string.
func NormalizeMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "802.3ad", "4", "lacp":
		return "802.3ad", nil
	case "balance-rr", "0", "rr", "round-robin":
		return "balance-rr", nil
	case "active-backup", "1", "backup":
		return "active-backup", nil
	case "balance-xor", "2", "xor":
		return "balance-xor", nil
	case "broadcast", "3":
		return "broadcast", nil
	case "balance-tlb", "5", "tlb":
		return "balance-tlb", nil
	case "balance-alb", "6", "alb":
		return "balance-alb", nil
	default:
		return "", fmt.Errorf("invalid bond mode: '%s'. Supported: 802.3ad, balance-rr, active-backup, balance-xor, broadcast, balance-tlb, balance-alb", mode)
	}
}

// ListBonds returns all configured bonding interfaces enriched with live kernel state.
func (m *BondingManager) ListBonds() ([]*BondInstance, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*BondInstance, 0, len(m.bonds))
	for _, b := range m.bonds {
		copyBond := *b
		copyBond.Slaves = make([]string, len(b.Slaves))
		copy(copyBond.Slaves, b.Slaves)
		m.enrichLiveStatus(&copyBond)
		result = append(result, &copyBond)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result, nil
}

// GetBond returns a single bond interface by name or ID enriched with live state.
func (m *BondingManager) GetBond(identifier string) (*BondInstance, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	b := m.findBondLocked(identifier)
	if b == nil {
		return nil, fmt.Errorf("bond interface '%s' not found", identifier)
	}

	copyBond := *b
	copyBond.Slaves = make([]string, len(b.Slaves))
	copy(copyBond.Slaves, b.Slaves)
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

func (m *BondingManager) findBondLocked(identifier string) *BondInstance {
	if b, ok := m.bonds[identifier]; ok {
		return b
	}
	for _, b := range m.bonds {
		if strings.EqualFold(b.Name, identifier) {
			return b
		}
	}
	return nil
}

// CreateBond creates and starts a new bonding interface.
func (m *BondingManager) CreateBond(req CreateBondRequest) (*BondInstance, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return nil, errors.New("bond name is required")
	}

	mode, err := NormalizeMode(req.Mode)
	if err != nil {
		return nil, err
	}

	if req.Miimon <= 0 {
		req.Miimon = 100
	}
	if req.MTU <= 0 {
		req.MTU = 1500
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, b := range m.bonds {
		if strings.EqualFold(b.Name, req.Name) {
			return nil, fmt.Errorf("bond interface '%s' already exists", req.Name)
		}
	}

	id := fmt.Sprintf("bond-%d", time.Now().UnixNano())
	instance := &BondInstance{
		ID:             id,
		Name:           req.Name,
		Mode:           mode,
		Slaves:         cleanSlavesList(req.Slaves),
		Primary:        strings.TrimSpace(req.Primary),
		LacpRate:       strings.ToLower(strings.TrimSpace(req.LacpRate)),
		XmitHashPolicy: strings.ToLower(strings.TrimSpace(req.XmitHashPolicy)),
		Miimon:         req.Miimon,
		Updelay:        req.Updelay,
		Downdelay:      req.Downdelay,
		MTU:            req.MTU,
		MACAddress:     strings.TrimSpace(req.MACAddress),
		Comment:        strings.TrimSpace(req.Comment),
		Disabled:       req.Disabled,
	}

	if err := m.applyKernelBond(instance); err != nil {
		return nil, fmt.Errorf("kernel error creating bond %s: %w", instance.Name, err)
	}

	m.bonds[id] = instance
	_ = m.save()

	copyBond := *instance
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

// UpdateBond updates an existing bond interface.
func (m *BondingManager) UpdateBond(identifier string, req UpdateBondRequest) (*BondInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	instance := m.findBondLocked(identifier)
	if instance == nil {
		return nil, fmt.Errorf("bond interface '%s' not found", identifier)
	}

	if req.Mode != "" {
		normMode, err := NormalizeMode(req.Mode)
		if err != nil {
			return nil, err
		}
		instance.Mode = normMode
	}

	if req.Miimon > 0 {
		instance.Miimon = req.Miimon
	}
	if req.Updelay >= 0 {
		instance.Updelay = req.Updelay
	}
	if req.Downdelay >= 0 {
		instance.Downdelay = req.Downdelay
	}
	if req.MTU > 0 {
		instance.MTU = req.MTU
	}
	if req.Primary != "" {
		instance.Primary = strings.TrimSpace(req.Primary)
	}
	if req.LacpRate != "" {
		instance.LacpRate = strings.ToLower(strings.TrimSpace(req.LacpRate))
	}
	if req.XmitHashPolicy != "" {
		instance.XmitHashPolicy = strings.ToLower(strings.TrimSpace(req.XmitHashPolicy))
	}
	if req.MACAddress != "" {
		instance.MACAddress = strings.TrimSpace(req.MACAddress)
	}
	if req.Comment != "" {
		instance.Comment = strings.TrimSpace(req.Comment)
	}
	instance.Disabled = req.Disabled

	if req.Slaves != nil {
		instance.Slaves = cleanSlavesList(req.Slaves)
	}

	if err := m.applyKernelBond(instance); err != nil {
		return nil, fmt.Errorf("kernel error updating bond %s: %w", instance.Name, err)
	}

	_ = m.save()

	copyBond := *instance
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

// DeleteBond deletes a bond interface and detaches its slaves.
func (m *BondingManager) DeleteBond(identifier string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	instance := m.findBondLocked(identifier)
	if instance == nil {
		return fmt.Errorf("bond interface '%s' not found", identifier)
	}

	// Detach all slaves in kernel
	m.releaseSlaves(instance.Name, instance.Slaves)

	// Delete kernel link
	if link, err := netlink.LinkByName(instance.Name); err == nil {
		_ = netlink.LinkDel(link)
	}

	delete(m.bonds, instance.ID)
	return m.save()
}

// SetBondState enables or disables a bond interface.
func (m *BondingManager) SetBondState(identifier string, disabled bool) (*BondInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	instance := m.findBondLocked(identifier)
	if instance == nil {
		return nil, fmt.Errorf("bond interface '%s' not found", identifier)
	}

	instance.Disabled = disabled
	if link, err := netlink.LinkByName(instance.Name); err == nil {
		if disabled {
			_ = netlink.LinkSetDown(link)
		} else {
			_ = netlink.LinkSetUp(link)
		}
	}

	_ = m.save()
	copyBond := *instance
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

// AddSlave adds an interface as a member slave to a bond.
func (m *BondingManager) AddSlave(identifier, slave string) (*BondInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	instance := m.findBondLocked(identifier)
	if instance == nil {
		return nil, fmt.Errorf("bond interface '%s' not found", identifier)
	}

	slave = strings.TrimSpace(slave)
	if slave == "" {
		return nil, errors.New("slave interface name cannot be empty")
	}

	for _, s := range instance.Slaves {
		if strings.EqualFold(s, slave) {
			copyBond := *instance
			m.enrichLiveStatus(&copyBond)
			return &copyBond, nil
		}
	}

	instance.Slaves = append(instance.Slaves, slave)
	if err := m.attachSlave(instance.Name, slave); err != nil {
		return nil, err
	}

	_ = m.save()
	copyBond := *instance
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

// RemoveSlave detaches an interface from a bond.
func (m *BondingManager) RemoveSlave(identifier, slave string) (*BondInstance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	instance := m.findBondLocked(identifier)
	if instance == nil {
		return nil, fmt.Errorf("bond interface '%s' not found", identifier)
	}

	slave = strings.TrimSpace(slave)
	found := false
	newSlaves := make([]string, 0, len(instance.Slaves))
	for _, s := range instance.Slaves {
		if strings.EqualFold(s, slave) {
			found = true
			continue
		}
		newSlaves = append(newSlaves, s)
	}

	if !found {
		return nil, fmt.Errorf("slave '%s' is not attached to bond '%s'", slave, instance.Name)
	}

	m.releaseSlave(slave)
	instance.Slaves = newSlaves
	_ = m.save()

	copyBond := *instance
	m.enrichLiveStatus(&copyBond)
	return &copyBond, nil
}

// SyncAll syncs all persisted bonds with the Linux kernel on startup.
func (m *BondingManager) SyncAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, b := range m.bonds {
		if err := m.applyKernelBond(b); err != nil {
			log.Printf("[Bonding] Failed to sync bond %s: %v", b.Name, err)
		} else {
			log.Printf("[Bonding] Synced bond %s (mode: %s, slaves: %v)", b.Name, b.Mode, b.Slaves)
		}
	}
}

// applyKernelBond ensures the bond net_device exists, has correct attributes, and attaches its slaves.
func (m *BondingManager) applyKernelBond(b *BondInstance) error {
	link, err := netlink.LinkByName(b.Name)
	if err != nil {
		// Create new bond
		la := netlink.NewLinkAttrs()
		la.Name = b.Name
		if b.MTU > 0 {
			la.MTU = b.MTU
		}
		if b.MACAddress != "" {
			if hw, err := net.ParseMAC(b.MACAddress); err == nil {
				la.HardwareAddr = hw
			}
		}

		bondLink := netlink.NewLinkBond(la)
		if mode, ok := netlink.StringToBondModeMap[b.Mode]; ok {
			bondLink.Mode = mode
		}
		if b.Miimon > 0 {
			bondLink.Miimon = b.Miimon
		}
		if b.Updelay > 0 {
			bondLink.UpDelay = b.Updelay
		}
		if b.Downdelay > 0 {
			bondLink.DownDelay = b.Downdelay
		}
		if b.LacpRate != "" {
			if rate, ok := netlink.StringToBondLacpRateMap[b.LacpRate]; ok {
				bondLink.LacpRate = rate
			}
		}
		if b.XmitHashPolicy != "" {
			if pol, ok := netlink.StringToBondXmitHashPolicyMap[b.XmitHashPolicy]; ok {
				bondLink.XmitHashPolicy = pol
			}
		}

		if err := netlink.LinkAdd(bondLink); err != nil {
			return fmt.Errorf("LinkAdd failed: %w", err)
		}
		link, err = netlink.LinkByName(b.Name)
		if err != nil {
			return fmt.Errorf("failed to fetch created link: %w", err)
		}
	} else {
		// Existing link: verify it's a bond
		if link.Type() != "bond" {
			return fmt.Errorf("interface '%s' exists but is not a bond (type: %s)", b.Name, link.Type())
		}
	}

	// Update MTU if needed
	if b.MTU > 0 && link.Attrs().MTU != b.MTU {
		_ = netlink.LinkSetMTU(link, b.MTU)
	}

	// Attach configured slaves
	targetSlaves := make(map[string]bool)
	for _, s := range b.Slaves {
		targetSlaves[s] = true
		if err := m.attachSlave(b.Name, s); err != nil {
			log.Printf("[Bonding] Warn: failed to attach slave %s to bond %s: %v", s, b.Name, err)
		}
	}

	// Detach any current slaves that are no longer in b.Slaves
	currentSlaves := m.getKernelSlaves(b.Name)
	for _, cs := range currentSlaves {
		if !targetSlaves[cs] {
			m.releaseSlave(cs)
		}
	}

	// Set Primary slave for active-backup
	if b.Mode == "active-backup" && b.Primary != "" {
		m.writeSysfs(b.Name, "primary", b.Primary)
	}

	// Bring UP/DOWN according to disabled state
	if b.Disabled {
		_ = netlink.LinkSetDown(link)
	} else {
		_ = netlink.LinkSetUp(link)
	}

	return nil
}

func (m *BondingManager) attachSlave(bondName, slaveName string) error {
	slaveLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		return fmt.Errorf("slave interface '%s' not found: %w", slaveName, err)
	}

	bondLink, err := netlink.LinkByName(bondName)
	if err != nil {
		return fmt.Errorf("bond interface '%s' not found: %w", bondName, err)
	}

	// If already enslaved to this bond, ensure it's UP and return
	if slaveLink.Attrs().MasterIndex == bondLink.Attrs().Index {
		_ = netlink.LinkSetUp(slaveLink)
		return nil
	}

	// Linux requires slave to be DOWN before changing master
	_ = netlink.LinkSetDown(slaveLink)
	if err := netlink.LinkSetMaster(slaveLink, bondLink); err != nil {
		// Try fallback via sysfs echo +slave
		if sysErr := m.writeSysfs(bondName, "slaves", "+"+slaveName); sysErr != nil {
			return fmt.Errorf("failed to attach slave %s to %s: %w", slaveName, bondName, err)
		}
	}
	_ = netlink.LinkSetUp(slaveLink)
	return nil
}

func (m *BondingManager) releaseSlave(slaveName string) {
	slaveLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		return
	}
	if slaveLink.Attrs().MasterIndex == 0 {
		return
	}
	_ = netlink.LinkSetDown(slaveLink)
	_ = netlink.LinkSetNoMaster(slaveLink)
	_ = netlink.LinkSetUp(slaveLink)
}

func (m *BondingManager) releaseSlaves(bondName string, slaves []string) {
	for _, s := range slaves {
		m.releaseSlave(s)
	}
	// Also release any remaining kernel slaves
	for _, cs := range m.getKernelSlaves(bondName) {
		m.releaseSlave(cs)
	}
}

func (m *BondingManager) getKernelSlaves(bondName string) []string {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/bonding/slaves", bondName))
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(data))
	return fields
}

func (m *BondingManager) writeSysfs(bondName, file, val string) error {
	path := fmt.Sprintf("/sys/class/net/%s/bonding/%s", bondName, file)
	return os.WriteFile(path, []byte(val+"\n"), 0644)
}

// enrichLiveStatus populates real-time kernel metrics for the bond instance.
func (m *BondingManager) enrichLiveStatus(b *BondInstance) {
	b.SlavesCount = len(b.Slaves)
	b.IPAddresses = make([]string, 0)
	b.SlavesDetail = make([]BondSlaveDetail, 0)

	link, err := netlink.LinkByName(b.Name)
	if err == nil {
		attrs := link.Attrs()
		b.Running = (attrs.Flags&net.FlagUp != 0) && (strings.ToUpper(attrs.OperState.String()) == "UP" || strings.ToUpper(attrs.OperState.String()) == "UNKNOWN")
		if b.MACAddress == "" {
			b.MACAddress = attrs.HardwareAddr.String()
		}
		if b.MTU == 0 {
			b.MTU = attrs.MTU
		}

		// Addresses
		if addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL); err == nil {
			for _, a := range addrs {
				b.IPAddresses = append(b.IPAddresses, a.IPNet.String())
			}
		}

		// Stats
		if attrs.Statistics != nil {
			b.RxPackets = attrs.Statistics.RxPackets
			b.TxPackets = attrs.Statistics.TxPackets
			b.RxBytes = attrs.Statistics.RxBytes
			b.TxBytes = attrs.Statistics.TxBytes
			b.RxHuman = formatBytes(attrs.Statistics.RxBytes)
			b.TxHuman = formatBytes(attrs.Statistics.TxBytes)
		}
	}

	// Parse /proc/net/bonding/<name> for detailed aggregator & slave stats
	m.parseProcBonding(b)
}

// parseProcBonding parses /proc/net/bonding/<name> output.
func (m *BondingManager) parseProcBonding(b *BondInstance) {
	path := fmt.Sprintf("/proc/net/bonding/%s", b.Name)
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var currentSlave *BondSlaveDetail

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		if strings.HasPrefix(key, "Slave Interface") {
			if currentSlave != nil {
				b.SlavesDetail = append(b.SlavesDetail, *currentSlave)
			}
			currentSlave = &BondSlaveDetail{
				Interface: val,
				MiiStatus: "unknown",
			}
			continue
		}

		if currentSlave != nil {
			switch key {
			case "MII Status":
				currentSlave.MiiStatus = strings.ToLower(val)
			case "Speed":
				currentSlave.Speed = val
			case "Duplex":
				currentSlave.Duplex = val
			case "Link Failure Count":
				if c, err := strconv.Atoi(val); err == nil {
					currentSlave.LinkFailureCount = c
				}
			case "Permanent HW addr":
				currentSlave.PermanentHWAddr = val
			case "Aggregator ID":
				if id, err := strconv.Atoi(val); err == nil {
					currentSlave.AggregatorID = id
				}
			}
		} else {
			// Global Bond properties
			switch key {
			case "MII Status":
				b.MiiStatus = strings.ToLower(val)
			case "Currently Active Slave":
				b.ActiveSlave = val
			case "Aggregator ID":
				if id, err := strconv.Atoi(val); err == nil {
					b.AggregatorID = id
				}
			case "Partner Mac Address":
				b.PartnerMAC = val
			}
		}
	}

	if currentSlave != nil {
		b.SlavesDetail = append(b.SlavesDetail, *currentSlave)
	}
}

func cleanSlavesList(raw []string) []string {
	seen := make(map[string]bool)
	res := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			res = append(res, s)
		}
	}
	return res
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
