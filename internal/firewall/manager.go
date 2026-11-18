package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	FirewallBaseDir       = "/etc/debtik/firewall"
	FilterStorePath       = "/etc/debtik/firewall/filter.json"
	NATStorePath          = "/etc/debtik/firewall/nat.json"
	MangleStorePath       = "/etc/debtik/firewall/mangle.json"
	AddressListsStorePath = "/etc/debtik/firewall/address_lists.json"
)

func getStorePaths() (string, string, string, string, string) {
	baseDir := FirewallBaseDir
	if d := os.Getenv("DEBTIK_FIREWALL_DIR"); d != "" {
		baseDir = d
	}
	return baseDir,
		filepath.Join(baseDir, "filter.json"),
		filepath.Join(baseDir, "nat.json"),
		filepath.Join(baseDir, "mangle.json"),
		filepath.Join(baseDir, "address_lists.json")
}

type FirewallManager struct {
	mu           sync.Mutex
	committed    []byte
	lastError    string
	applied      bool
	filterRules  []FilterRule
	natRules     []NATRule
	mangleRules  []MangleRule
	addressLists []AddressListEntry
	geoIPMgr     *GeoIPManager
}

func NewFirewallManager() *FirewallManager {
	m := &FirewallManager{
		filterRules:  make([]FilterRule, 0),
		natRules:     make([]NATRule, 0),
		mangleRules:  make([]MangleRule, 0),
		addressLists: make([]AddressListEntry, 0),
		geoIPMgr:     NewGeoIPManager(),
	}
	m.geoIPMgr.referenced = m.geoReferenced
	loadErr := m.load()
	m.remember()
	if loadErr != nil {
		m.lastError = loadErr.Error()
		log.Printf("Firewall configuration not loaded: %v", loadErr)
		return m
	}
	// Defaults are installed only once, never because a user intentionally saved
	// an empty list or deleted all rules.
	fresh := true
	_, fPath, nPath, mPath, aPath := getStorePaths()
	for _, path := range []string{fPath, nPath, mPath, aPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			fresh = false
		}
	}
	if fresh {
		if err := m.initDefaultRules(); err != nil {
			m.lastError = err.Error()
			return m
		}
	}
	if err := m.Apply(); err != nil {
		log.Printf("Firewall not applied: %v", err)
	}
	m.remember()
	return m
}

func (m *FirewallManager) initDefaultRules() error {
	if len(m.natRules) == 0 {
		// Default Masquerade NAT only on WAN
		m.natRules = append(m.natRules, NATRule{
			ID:               fmt.Sprintf("nat-%d", time.Now().UnixNano()),
			Order:            1,
			Chain:            "postrouting",
			Action:           "masquerade",
			OutInterfaceList: "WAN",
			Comment:          "defconf: masquerade outgoing traffic to WAN",
			Disabled:         false,
		})
	}

	if len(m.filterRules) == 0 {
		// Default Fasttrack / Established,Related Filter
		m.filterRules = append(m.filterRules, FilterRule{
			ID:              fmt.Sprintf("filter-%d-1", time.Now().UnixNano()),
			Order:           1,
			Chain:           "input",
			Action:          "accept",
			ConnectionState: []string{"established", "related"},
			Comment:         "defconf: accept established,related",
			Disabled:        false,
		})

		m.filterRules = append(m.filterRules, FilterRule{
			ID:              fmt.Sprintf("filter-%d-2", time.Now().UnixNano()),
			Order:           2,
			Chain:           "forward",
			Action:          "accept",
			ConnectionState: []string{"established", "related"},
			Comment:         "defconf: accept established,related forward",
			Disabled:        false,
		})
	}

	return m.save()
}

func (m *FirewallManager) load() error {
	var failures []error
	_, fPath, nPath, mPath, aPath := getStorePaths()
	for path, target := range map[string]any{fPath: &m.filterRules, nPath: &m.natRules, mPath: &m.mangleRules, aPath: &m.addressLists} {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			err = json.Unmarshal(data, target)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", path, err))
		}
	}
	if m.filterRules == nil {
		m.filterRules = []FilterRule{}
	}
	// Older releases implicitly compiled port matches with protocol=all as TCP.
	// Keep the existing kernel behavior and expose the actual protocol on edit.
	for i := range m.natRules {
		r := &m.natRules[i]
		if (r.Protocol == "" || r.Protocol == "all") && (r.SrcPort != "" || r.DstPort != "" || r.AnyPort != "") {
			r.Protocol = "tcp"
			log.Printf("NAT rule %s: migrated legacy implicit TCP port match", r.ID)
		}
	}
	if m.natRules == nil {
		m.natRules = []NATRule{}
	}
	if m.mangleRules == nil {
		m.mangleRules = []MangleRule{}
	}
	if m.addressLists == nil {
		m.addressLists = []AddressListEntry{}
	}
	return errors.Join(failures...)
}

func (m *FirewallManager) snapshot() []byte {
	data, _ := json.Marshal([]any{m.filterRules, m.natRules, m.mangleRules, m.addressLists})
	return data
}
func (m *FirewallManager) remember() { m.committed = m.snapshot() }
func (m *FirewallManager) restore(data []byte) {
	var fields []json.RawMessage
	if json.Unmarshal(data, &fields) == nil && len(fields) == 4 {
		_ = json.Unmarshal(fields[0], &m.filterRules)
		_ = json.Unmarshal(fields[1], &m.natRules)
		_ = json.Unmarshal(fields[2], &m.mangleRules)
		_ = json.Unmarshal(fields[3], &m.addressLists)
	}
}
func (m *FirewallManager) save() error {
	baseDir, fPath, nPath, mPath, aPath := getStorePaths()
	if err := os.MkdirAll(baseDir, 0755); err != nil {
		return err
	}
	files := map[string][]byte{}
	for path, value := range map[string]any{fPath: m.filterRules, nPath: m.natRules, mPath: m.mangleRules, aPath: m.addressLists} {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		files[path] = data
	}
	return saveFileGroup(files)
}
func (m *FirewallManager) commitChange() error {
	before := append([]byte(nil), m.committed...)
	err := m.Apply()
	if err == nil {
		err = m.save()
	}
	if err != nil {
		m.restore(before)
		rollbackErr := m.Apply()
		saveErr := m.save()
		if rollbackErr != nil || saveErr != nil {
			m.lastError = fmt.Sprintf("firewall change failed: %v; rollback apply: %v; rollback save: %v", err, rollbackErr, saveErr)
			m.applied = false
			return errors.New(m.lastError)
		}
		return err
	}
	m.remember()
	return nil
}
func (m *FirewallManager) Reapply() error { m.mu.Lock(); defer m.mu.Unlock(); return m.Apply() }

// Apply re-synchronizes AddressLists & GeoIP sets with ipset and applies iptables
func (m *FirewallManager) Apply() (result error) {
	defer func() {
		m.applied = result == nil
		m.lastError = ""
		if result != nil {
			m.lastError = result.Error()
		}
	}()
	for _, r := range m.filterRules {
		if err := validateRule("filter", r); err != nil {
			return err
		}
	}
	for _, r := range m.natRules {
		if err := validateRule("nat", r); err != nil {
			return err
		}
	}
	for _, r := range m.mangleRules {
		if err := validateRule("mangle", r); err != nil {
			return err
		}
	}

	if os.Getenv("DEBTIK_NO_IPTABLES_APPLY") == "1" {
		m.applied = true
		return nil
	}

	// Sync GeoIP country sets
	if m.geoIPMgr != nil {

		// Also ensure any GeoIP lists explicitly referenced in active rules are loaded into ipset
		for _, r := range m.filterRules {
			if !r.Disabled {
				if r.SrcGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.SrcGeoIP); err != nil {
						return err
					}
				}
				if r.DstGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.DstGeoIP); err != nil {
						return err
					}
				}
			}
		}
		for _, r := range m.natRules {
			if !r.Disabled {
				if r.SrcGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.SrcGeoIP); err != nil {
						return err
					}
				}
				if r.DstGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.DstGeoIP); err != nil {
						return err
					}
				}
			}
		}
		for _, r := range m.mangleRules {
			if !r.Disabled {
				if r.SrcGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.SrcGeoIP); err != nil {
						return err
					}
				}
				if r.DstGeoIP != "" {
					if err := m.geoIPMgr.EnsureCountryOrPreset(r.DstGeoIP); err != nil {
						return err
					}
				}
			}
		}
	}

	// Collect any custom address lists referenced in active rules
	var refLists []string
	for _, r := range m.filterRules {
		if !r.Disabled {
			if r.SrcAddressList != "" {
				refLists = append(refLists, r.SrcAddressList)
			}
			if r.DstAddressList != "" {
				refLists = append(refLists, r.DstAddressList)
			}
			if r.AddressList != "" {
				refLists = append(refLists, r.AddressList)
			}
		}
	}
	for _, r := range m.natRules {
		if !r.Disabled {
			if r.SrcAddressList != "" {
				refLists = append(refLists, r.SrcAddressList)
			}
			if r.DstAddressList != "" {
				refLists = append(refLists, r.DstAddressList)
			}
			if r.AddressList != "" {
				refLists = append(refLists, r.AddressList)
			}
		}
	}
	for _, r := range m.mangleRules {
		if !r.Disabled {
			if r.SrcAddressList != "" {
				refLists = append(refLists, r.SrcAddressList)
			}
			if r.DstAddressList != "" {
				refLists = append(refLists, r.DstAddressList)
			}
			if r.AddressList != "" {
				refLists = append(refLists, r.AddressList)
			}
		}
	}

	// Sync custom ipset address lists
	if err := SyncAddressLists(m.addressLists, refLists...); err != nil {
		return err
	}

	if err := ApplyDualStack(m.filterRules, m.natRules, m.mangleRules); err != nil {
		return err
	}
	collectUnusedAddressLists(m.addressLists, refLists)
	return nil
}

func (m *FirewallManager) GeoIP() *GeoIPManager {
	return m.geoIPMgr
}

// ==================== Filter Rules ====================

func (m *FirewallManager) ListFilterRules() []FilterRule {
	m.mu.Lock()
	defer m.mu.Unlock()

	counters, _ := ReadRuleCounters(m.filterRules, m.natRules, m.mangleRules)

	res := make([]FilterRule, len(m.filterRules))
	for i, r := range m.filterRules {
		res[i] = r
		if c, ok := counters[r.ID]; ok {
			res[i].Packets = c[0]
			res[i].Bytes = c[1]
		}
	}
	return res
}

func (m *FirewallManager) SaveFilterRule(r FilterRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r = normalizeNativeRule("filter", r).(FilterRule)
	if err := validateNewPortProtocol(r); err != nil {
		return err
	}
	if err := validateChainPlacement("filter", r); err != nil {
		return err
	}

	if r.ID == "" {
		r.ID = fmt.Sprintf("filter-%d", time.Now().UnixNano())
	}

	found := false
	for i, existing := range m.filterRules {
		if existing.ID == r.ID {
			r.Order = existing.Order
			m.filterRules[i] = r
			found = true
			break
		}
	}
	if !found {
		r.Order = len(m.filterRules) + 1
		m.filterRules = append(m.filterRules, r)
	}

	return m.commitChange()
}

func (m *FirewallManager) DeleteFilterRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var updated []FilterRule
	for _, r := range m.filterRules {
		if r.ID != id {
			updated = append(updated, r)
		}
	}
	for i := range updated {
		updated[i].Order = i + 1
	}
	m.filterRules = updated

	return m.commitChange()
}

func (m *FirewallManager) MoveFilterRule(id string, dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, r := range m.filterRules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("rule not found")
	}

	chains := make([]string, len(m.filterRules))
	for i, rule := range m.filterRules {
		chains[i] = rule.Chain
	}
	other, err := neighboringChainRule(chains, idx, dir, false)
	if err != nil {
		return err
	}
	if other >= 0 {
		m.filterRules[idx], m.filterRules[other] = m.filterRules[other], m.filterRules[idx]
	}

	for i := range m.filterRules {
		m.filterRules[i].Order = i + 1
	}

	return m.commitChange()
}

func (m *FirewallManager) SetFilterRuleState(id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.filterRules {
		if m.filterRules[i].ID == id {
			m.filterRules[i].Disabled = disabled
			return m.commitChange()
		}
	}
	return fmt.Errorf("rule not found")
}

// ==================== NAT Rules ====================

func (m *FirewallManager) ListNATRules() []NATRule {
	m.mu.Lock()
	defer m.mu.Unlock()

	counters, _ := ReadRuleCounters(m.filterRules, m.natRules, m.mangleRules)

	res := make([]NATRule, len(m.natRules))
	for i, r := range m.natRules {
		res[i] = r
		if c, ok := counters[r.ID]; ok {
			res[i].Packets = c[0]
			res[i].Bytes = c[1]
		}
	}
	return res
}

func (m *FirewallManager) SaveNATRule(r NATRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r = normalizeNativeRule("nat", r).(NATRule)
	if err := validateNewPortProtocol(r); err != nil {
		return err
	}
	if err := validateChainPlacement("nat", r); err != nil {
		return err
	}

	if r.ID == "" {
		r.ID = fmt.Sprintf("nat-%d", time.Now().UnixNano())
	}

	found := false
	for i, existing := range m.natRules {
		if existing.ID == r.ID {
			r.Order = existing.Order
			m.natRules[i] = r
			found = true
			break
		}
	}
	if !found {
		r.Order = len(m.natRules) + 1
		m.natRules = append(m.natRules, r)
	}

	return m.commitChange()
}

func (m *FirewallManager) DeleteNATRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var updated []NATRule
	for _, r := range m.natRules {
		if r.ID != id {
			updated = append(updated, r)
		}
	}
	for i := range updated {
		updated[i].Order = i + 1
	}
	m.natRules = updated

	return m.commitChange()
}

func (m *FirewallManager) MoveNATRule(id string, dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, r := range m.natRules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("rule not found")
	}

	chains := make([]string, len(m.natRules))
	for i, rule := range m.natRules {
		chains[i] = rule.Chain
	}
	other, err := neighboringChainRule(chains, idx, dir, true)
	if err != nil {
		return err
	}
	if other >= 0 {
		m.natRules[idx], m.natRules[other] = m.natRules[other], m.natRules[idx]
	}

	for i := range m.natRules {
		m.natRules[i].Order = i + 1
	}

	return m.commitChange()
}

func (m *FirewallManager) SetNATRuleState(id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.natRules {
		if m.natRules[i].ID == id {
			m.natRules[i].Disabled = disabled
			return m.commitChange()
		}
	}
	return fmt.Errorf("rule not found")
}

// ==================== Mangle Rules ====================

func (m *FirewallManager) ListMangleRules() []MangleRule {
	m.mu.Lock()
	defer m.mu.Unlock()

	counters, _ := ReadRuleCounters(m.filterRules, m.natRules, m.mangleRules)

	res := make([]MangleRule, len(m.mangleRules))
	for i, r := range m.mangleRules {
		res[i] = r
		if c, ok := counters[r.ID]; ok {
			res[i].Packets = c[0]
			res[i].Bytes = c[1]
		}
	}
	return res
}

func (m *FirewallManager) SaveMangleRule(r MangleRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r = normalizeNativeRule("mangle", r).(MangleRule)
	if err := validateNewPortProtocol(r); err != nil {
		return err
	}
	if err := validateChainPlacement("mangle", r); err != nil {
		return err
	}

	if r.ID == "" {
		r.ID = fmt.Sprintf("mangle-%d", time.Now().UnixNano())
	}

	found := false
	for i, existing := range m.mangleRules {
		if existing.ID == r.ID {
			r.Order = existing.Order
			m.mangleRules[i] = r
			found = true
			break
		}
	}
	if !found {
		r.Order = len(m.mangleRules) + 1
		m.mangleRules = append(m.mangleRules, r)
	}

	return m.commitChange()
}

func (m *FirewallManager) DeleteMangleRule(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var updated []MangleRule
	for _, r := range m.mangleRules {
		if r.ID != id {
			updated = append(updated, r)
		}
	}
	for i := range updated {
		updated[i].Order = i + 1
	}
	m.mangleRules = updated

	return m.commitChange()
}

func (m *FirewallManager) MoveMangleRule(id string, dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, r := range m.mangleRules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("rule not found")
	}

	chains := make([]string, len(m.mangleRules))
	for i, rule := range m.mangleRules {
		chains[i] = rule.Chain
	}
	other, err := neighboringChainRule(chains, idx, dir, false)
	if err != nil {
		return err
	}
	if other >= 0 {
		m.mangleRules[idx], m.mangleRules[other] = m.mangleRules[other], m.mangleRules[idx]
	}

	for i := range m.mangleRules {
		m.mangleRules[i].Order = i + 1
	}

	return m.commitChange()
}

func (m *FirewallManager) SetMangleRuleState(id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.mangleRules {
		if m.mangleRules[i].ID == id {
			m.mangleRules[i].Disabled = disabled
			return m.commitChange()
		}
	}
	return fmt.Errorf("rule not found")
}

// ==================== Address Lists ====================

func (m *FirewallManager) ListAddressLists() []AddressListEntry {
	m.mu.Lock()
	defer m.mu.Unlock()

	res := make([]AddressListEntry, len(m.addressLists))
	copy(res, m.addressLists)
	return append(res, m.dynamicEntries()...)
}

func (m *FirewallManager) SaveAddressListEntry(e AddressListEntry) error {
	if e.Dynamic || e.Timeout != 0 {
		return fmt.Errorf("dynamic entries are managed by packet rules")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if e.ID == "" {
		e.ID = fmt.Sprintf("addrlist-%d", time.Now().UnixNano())
	}

	found := false
	for i, existing := range m.addressLists {
		if existing.ID == e.ID {
			m.addressLists[i] = e
			found = true
			break
		}
	}
	if !found {
		m.addressLists = append(m.addressLists, e)
	}

	return m.commitChange()
}

func (m *FirewallManager) DeleteAddressListEntry(id string) error {
	if strings.HasPrefix(id, "dynamic-") {
		m.mu.Lock()
		defer m.mu.Unlock()
		return deleteDynamicEntry(id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var updated []AddressListEntry
	for _, e := range m.addressLists {
		if e.ID != id {
			updated = append(updated, e)
		}
	}
	m.addressLists = updated

	return m.commitChange()
}

func (m *FirewallManager) SetAddressListEntryState(id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := range m.addressLists {
		if m.addressLists[i].ID == id {
			m.addressLists[i].Disabled = disabled
			return m.commitChange()
		}
	}
	return fmt.Errorf("address list entry not found")
}

func (m *FirewallManager) ResetCounters() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, binary := range []string{"iptables", "ip6tables"} {
		out, err := exec.Command(binary + "-save").Output()
		if err != nil {
			if binary == "iptables" {
				return err
			}
			continue
		}
		table := ""
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "*") {
				table = line[1:]
			}
			if strings.HasPrefix(line, ":DT_") {
				chain := strings.Fields(line)[0][1:]
				if err := exec.Command(binary, "-t", table, "-Z", chain).Run(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (m *FirewallManager) GetSummary() FirewallSummary {
	m.mu.Lock()
	defer m.mu.Unlock()

	conns, connErr := ListActiveConnections()
	connectionError := ""
	if connErr != nil {
		connectionError = connErr.Error()
	}

	geoCount := 0
	geoSubnets := 0
	if m.geoIPMgr != nil {
		status := m.geoIPMgr.GetStatus()
		if c, ok := status["enabled_count"].(int); ok {
			geoCount = c
		}
		if s, ok := status["total_subnets"].(int); ok {
			geoSubnets = s
		}
	}

	return FirewallSummary{
		FilterRulesCount:  len(m.filterRules),
		NATRulesCount:     len(m.natRules),
		MangleRulesCount:  len(m.mangleRules),
		AddressListsCount: len(m.addressLists),
		GeoCountriesCount: geoCount,
		GeoSubnetsCount:   geoSubnets,
		ActiveConnections: len(conns),
		ConnectionsError:  connectionError,
		Applied:           m.applied, LastError: m.lastError,
	}
}

// RenameInterface updates firewall rule interface names when an interface is renamed.
func (m *FirewallManager) RenameInterface(oldName, newName string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	changed := false
	for i := range m.filterRules {
		if m.filterRules[i].InInterface == oldName {
			m.filterRules[i].InInterface = newName
			changed = true
		}
		if m.filterRules[i].OutInterface == oldName {
			m.filterRules[i].OutInterface = newName
			changed = true
		}
	}
	for i := range m.natRules {
		if m.natRules[i].InInterface == oldName {
			m.natRules[i].InInterface = newName
			changed = true
		}
		if m.natRules[i].OutInterface == oldName {
			m.natRules[i].OutInterface = newName
			changed = true
		}
	}
	for i := range m.mangleRules {
		if m.mangleRules[i].InInterface == oldName {
			m.mangleRules[i].InInterface = newName
			changed = true
		}
		if m.mangleRules[i].OutInterface == oldName {
			m.mangleRules[i].OutInterface = newName
			changed = true
		}
	}
	if changed {
		if err := m.commitChange(); err != nil {
			m.lastError = err.Error()
			log.Printf("Firewall rename failed: %v", err)
		}
	}
}

// Rules in different kernel chains never run in the same sequence. Move to the
// adjacent rule in the same chain even when the stored list interleaves chains.
func neighboringChainRule(chains []string, index int, direction string, nat bool) (int, error) {
	step := 0
	switch direction {
	case "up":
		step = -1
	case "down":
		step = 1
	default:
		return -1, fmt.Errorf("direction must be up or down")
	}
	if index < 0 || index >= len(chains) {
		return -1, fmt.Errorf("rule not found")
	}
	canonical := func(s string) string {
		s = strings.ToLower(s)
		if nat && s == "dstnat" {
			return "prerouting"
		}
		if nat && s == "srcnat" {
			return "postrouting"
		}
		return s
	}
	target := canonical(chains[index])
	for i := index + step; i >= 0 && i < len(chains); i += step {
		if canonical(chains[i]) == target {
			return i, nil
		}
	}
	return -1, nil
}

// ReorderFilterRules reorders filter rules according to a list of rule IDs.
// Supports full table reordering or subset (e.g. filtered by chain) reordering.
func (m *FirewallManager) ReorderFilterRules(ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.filterRules = reorderRulesSubset(
		m.filterRules,
		func(r FilterRule) string { return r.ID },
		func(r *FilterRule, order int) { r.Order = order },
		ids,
	)
	return m.commitChange()
}

// ReorderNATRules reorders NAT rules according to a list of rule IDs.
func (m *FirewallManager) ReorderNATRules(ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.natRules = reorderRulesSubset(
		m.natRules,
		func(r NATRule) string { return r.ID },
		func(r *NATRule, order int) { r.Order = order },
		ids,
	)
	return m.commitChange()
}

// ReorderMangleRules reorders mangle rules according to a list of rule IDs.
func (m *FirewallManager) ReorderMangleRules(ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.mangleRules = reorderRulesSubset(
		m.mangleRules,
		func(r MangleRule) string { return r.ID },
		func(r *MangleRule, order int) { r.Order = order },
		ids,
	)
	return m.commitChange()
}

// reorderRulesSubset reorders items matching the given IDs in-place without disturbing
// the relative positions of items not included in ids.
func reorderRulesSubset[T any](rules []T, getID func(T) string, setOrder func(*T, int), ids []string) []T {
	if len(ids) == 0 || len(rules) == 0 {
		return rules
	}

	idSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}

	itemMap := make(map[string]T, len(rules))
	for _, r := range rules {
		itemMap[getID(r)] = r
	}

	queue := make([]T, 0, len(ids))
	for _, id := range ids {
		if item, ok := itemMap[id]; ok {
			queue = append(queue, item)
		}
	}

	qIdx := 0
	res := make([]T, len(rules))
	for i, r := range rules {
		if idSet[getID(r)] && qIdx < len(queue) {
			res[i] = queue[qIdx]
			qIdx++
		} else {
			res[i] = r
		}
	}

	for i := range res {
		setOrder(&res[i], i+1)
	}
	return res
}
