package webfilter

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	MaxLogs = 3000
)

var (
	ConfigFile = "/etc/debtik/webfilter/config.json"
)

type ConfigData struct {
	Settings    WebFilterSettings `json:"settings"`
	Policies    []Policy          `json:"policies"`
	CustomRules []CustomRule      `json:"custom_rules"`
}

type Manager struct {
	mu             sync.RWMutex
	settings       WebFilterSettings
	policies       []Policy
	customRules    []CustomRule
	trie           *DomainTrie
	server         *DNSServer
	recentBlocks   *RecentBlockCache
	logs           []LogEntry
	blockedLogs    []LogEntry
	logMu          sync.RWMutex
	queriesTotal   uint64
	queriesBlocked uint64
}

func NewManager() *Manager {
	m := &Manager{
		trie:         NewDomainTrie(),
		recentBlocks: NewRecentBlockCache(),
		settings: WebFilterSettings{
			Enabled:             false,
			ListenPort:          5354,
			UpstreamDNS:         "127.0.0.1:53",
			BlockedAction:       "blockpage",
			BlockPageIP:         "",
			SafeSearch:          false,
			BlockDoH:            true,
			InterceptInterfaces: []string{},
			InterceptSubnets:    []string{},
			BypassIPs:           []string{},
			AutoUpdateFeeds:     true,
			UpdateInterval:      "daily",
		},
		policies: []Policy{
			{
				ID:                "policy-default",
				Name:              "Default Protection",
				Priority:          10,
				Enabled:           true,
				Targets:           []string{"*"},
				BlockedCategories: []string{"malware", "adult", "gambling"},
				Comment:           "Default policy blocking malware, pornography, and gambling",
			},
		},
		customRules: []CustomRule{},
		logs:        make([]LogEntry, 0, MaxLogs),
		blockedLogs: make([]LogEntry, 0, MaxLogs),
	}

	m.server = NewDNSServer(m)
	_ = EnsureCategoryFiles()
	m.load()

	// If enabled, apply
	if m.settings.Enabled {
		if err := m.Apply(); err != nil {
			log.Printf("[WebFilter] Error applying initial configuration: %v", err)
		}
	}

	return m
}

func (m *Manager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(ConfigFile)
	if err != nil {
		return
	}

	var cfg ConfigData
	if err := json.Unmarshal(data, &cfg); err == nil {
		if cfg.Settings.ListenPort <= 0 {
			cfg.Settings.ListenPort = 5354
		}
		if cfg.Settings.UpstreamDNS == "" {
			cfg.Settings.UpstreamDNS = "127.0.0.1:53"
		}
		if cfg.Settings.BlockedAction == "" || cfg.Settings.BlockedAction == "sinkhole" {
			cfg.Settings.BlockedAction = "blockpage"
		}
		if cfg.Settings.SafeSearchEnabled && !cfg.Settings.SafeSearch {
			cfg.Settings.SafeSearch = true
		}
		if cfg.Settings.SafeSearch && !cfg.Settings.SafeSearchEnabled {
			cfg.Settings.SafeSearchEnabled = true
		}
		if cfg.Settings.BlockDoHDot && !cfg.Settings.BlockDoH {
			cfg.Settings.BlockDoH = true
		}
		if cfg.Settings.BlockDoH && !cfg.Settings.BlockDoHDot {
			cfg.Settings.BlockDoHDot = true
		}
		m.settings = cfg.Settings
		if cfg.Policies != nil {
			for i := range cfg.Policies {
				p := &cfg.Policies[i]
				if len(p.Categories) == 0 && len(p.BlockedCategories) > 0 {
					p.Categories = p.BlockedCategories
				}
				if len(p.BlockedCategories) == 0 && len(p.Categories) > 0 {
					p.BlockedCategories = p.Categories
				}
				if len(p.TargetSubnets) == 0 && len(p.Targets) > 0 {
					p.TargetSubnets = p.Targets
				}
			}
			m.policies = cfg.Policies
		}
		if len(m.policies) == 0 {
			m.policies = []Policy{
				{
					ID:                "policy-default",
					Name:              "Default Protection",
					Priority:          10,
					Enabled:           true,
					Targets:           []string{"*"},
					BlockedCategories: []string{"adult", "gambling", "malware"},
					Categories:        []string{"adult", "gambling", "malware"},
					TargetSubnets:     []string{"*"},
					Comment:           "Default policy blocking malware, pornography, and gambling",
				},
			}
		}
		if cfg.CustomRules != nil {
			m.customRules = cfg.CustomRules
		}
	}
}

func (m *Manager) saveLocked() error {
	_ = os.MkdirAll(filepath.Dir(ConfigFile), 0755)

	cfg := ConfigData{
		Settings:    m.settings,
		Policies:    m.policies,
		CustomRules: m.customRules,
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ConfigFile, data, 0644)
}

func (m *Manager) Apply() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.saveLocked(); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}

	if !m.settings.Enabled {
		if m.server != nil {
			m.server.Stop()
		}
		RemoveFirewallRules()
		log.Printf("[WebFilter] Service disabled and firewall rules removed")
		return nil
	}

	// 1. Reload all category domains into Trie
	if m.trie == nil {
		m.trie = NewDomainTrie()
	} else {
		m.trie.Clear()
	}
	totalLoaded := 0
	for _, cat := range BuiltinCategories {
		domains, err := LoadCategoryDomains(cat.ID)
		if err == nil {
			for _, d := range domains {
				m.trie.Insert(d, cat.ID)
			}
			totalLoaded += len(domains)
		}
	}
	log.Printf("[WebFilter] Loaded %d categorized domains into Trie", totalLoaded)

	// 2. Start DNS Filter Server
	if m.server != nil {
		port := m.settings.ListenPort
		if port <= 0 {
			port = 5354
		}
		if err := m.server.Start(port); err != nil {
			return fmt.Errorf("starting DNS filter server: %w", err)
		}
	}

	// 3. Apply Firewall Redirection Rules
	if err := ApplyFirewallRules(m.settings); err != nil {
		return fmt.Errorf("applying firewall rules: %w", err)
	}

	return nil
}

// -------------------------------------------------------------
// Live Telemetry & Status
// -------------------------------------------------------------

func (m *Manager) GetStatus() WebFilterStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()

	categories := make([]CategoryInfo, len(BuiltinCategories))
	copy(categories, BuiltinCategories)

	totalDomains := 0
	for i := range categories {
		domains, err := LoadCategoryDomains(categories[i].ID)
		if err == nil {
			categories[i].DomainCount = len(domains)
			totalDomains += len(domains)
		}
	}

	activePolicies := 0
	for _, p := range m.policies {
		if p.Enabled {
			activePolicies++
		}
	}

	return WebFilterStatus{
		Running:        m.settings.Enabled && m.server.running,
		Port:           m.settings.ListenPort,
		TotalDomains:   totalDomains,
		ActivePolicies: activePolicies,
		QueriesTotal:   m.queriesTotal,
		QueriesBlocked: m.queriesBlocked,
		Categories:     categories,
	}
}

// -------------------------------------------------------------
// Query Policy Evaluation
// -------------------------------------------------------------

func (m *Manager) IsEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.Enabled
}

func (m *Manager) RecordRecentBlock(clientIP, domain, category, policy, reason string) {
	if m != nil && m.recentBlocks != nil {
		m.recentBlocks.Add(clientIP, domain, category, policy, reason)
	}
}

func (m *Manager) IsClientBypassed(clientIP string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, b := range m.settings.BypassIPs {
		b = strings.TrimSpace(b)
		if b == clientIP {
			return true
		}
		// Check subnet bypass
		if strings.Contains(b, "/") {
			_, ipNet, err := net.ParseCIDR(b)
			if err == nil && ipNet.Contains(net.ParseIP(clientIP)) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) IsSafeSearchEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.SafeSearch
}

func (m *Manager) GetUpstreamDNS() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.UpstreamDNS
}

func (m *Manager) GetBlockedAction() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.BlockedAction
}

func (m *Manager) IsWhitelisted(domain string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	d := normalizeDomain(domain)
	for _, r := range m.customRules {
		if r.Enabled && r.Type == "allow" {
			target := normalizeDomain(r.Domain)
			if target == d || strings.HasSuffix(d, "."+target) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) IsBlacklisted(domain string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	d := normalizeDomain(domain)
	for _, r := range m.customRules {
		if r.Enabled && r.Type == "block" {
			target := normalizeDomain(r.Domain)
			if target == d || strings.HasSuffix(d, "."+target) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) FindPolicyForClient(clientIP string) *Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var defaultPolicy *Policy

	for i := range m.policies {
		p := &m.policies[i]
		if !p.Enabled {
			continue
		}
		for _, target := range p.Targets {
			target = strings.TrimSpace(target)
			if target == "*" || target == "all" {
				if defaultPolicy == nil {
					defaultPolicy = p
				}
				continue
			}
			if target == clientIP {
				return p
			}
			if strings.Contains(target, "/") {
				_, ipNet, err := net.ParseCIDR(target)
				if err == nil && ipNet.Contains(net.ParseIP(clientIP)) {
					return p
				}
			}
		}
	}

	return defaultPolicy
}

func (m *Manager) IsPolicyBlockingCategory(p *Policy, category string) bool {
	if p == nil || category == "" {
		return false
	}

	// Check schedule if enabled
	if p.ScheduleEnabled {
		now := time.Now()
		weekday := int(now.Weekday())
		dayMatched := false
		for _, d := range p.ScheduleDays {
			if d == weekday {
				dayMatched = true
				break
			}
		}
		if !dayMatched {
			return false // Schedule not active today
		}

		curHM := now.Format("15:04")
		if p.ScheduleStart != "" && curHM < p.ScheduleStart {
			return false
		}
		if p.ScheduleEnd != "" && curHM > p.ScheduleEnd {
			return false
		}
	}

	for _, blocked := range p.BlockedCategories {
		if strings.EqualFold(blocked, category) {
			return true
		}
	}
	return false
}

// -------------------------------------------------------------
// Logging
// -------------------------------------------------------------

func (m *Manager) RecordLog(clientIP, domain, category, policy, action, reason string) {
	m.logMu.Lock()
	defer m.logMu.Unlock()

	entry := LogEntry{
		ID:         fmt.Sprintf("log-%d", time.Now().UnixNano()),
		Timestamp:  time.Now(),
		ClientIP:   clientIP,
		Domain:     domain,
		Category:   category,
		Policy:     policy,
		PolicyName: policy,
		Action:     action,
		Reason:     reason,
	}

	if len(m.logs) >= MaxLogs {
		m.logs = m.logs[1:]
	}
	m.logs = append(m.logs, entry)

	if action == "blocked" {
		if len(m.blockedLogs) >= MaxLogs {
			m.blockedLogs = m.blockedLogs[1:]
		}
		m.blockedLogs = append(m.blockedLogs, entry)
		log.Printf("[WebFilter] BLOCKED: %s from %s (cat: %s, policy: %s, reason: %s)", domain, clientIP, category, policy, reason)
	}
}

func (m *Manager) GetLogs(limit int, actionFilter string) []LogEntry {
	m.logMu.RLock()
	defer m.logMu.RUnlock()

	if limit <= 0 {
		limit = 100
	}

	filtered := make([]LogEntry, 0)

	// If blocked only is requested, read from dedicated blockedLogs buffer so blocked events are never evicted by allowed traffic
	if strings.EqualFold(actionFilter, "blocked") {
		for i := len(m.blockedLogs) - 1; i >= 0; i-- {
			filtered = append(filtered, m.blockedLogs[i])
			if len(filtered) >= limit {
				break
			}
		}
		return filtered
	}

	// Traverse in reverse (newest first)
	for i := len(m.logs) - 1; i >= 0; i-- {
		e := m.logs[i]
		if actionFilter != "" && !strings.EqualFold(e.Action, actionFilter) {
			continue
		}
		filtered = append(filtered, e)
		if len(filtered) >= limit {
			break
		}
	}
	return filtered
}

// -------------------------------------------------------------
// Settings & CRUD
// -------------------------------------------------------------

func (m *Manager) GetSettings() WebFilterSettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.settings
	s.SafeSearchEnabled = s.SafeSearch
	s.BlockDoHDot = s.BlockDoH
	return s
}

func (m *Manager) SaveSettings(s WebFilterSettings) error {
	m.mu.Lock()
	if s.ListenPort <= 0 {
		s.ListenPort = 5354
	}
	if s.UpstreamDNS == "" {
		s.UpstreamDNS = "127.0.0.1:53"
	}
	if s.SafeSearchEnabled && !s.SafeSearch {
		s.SafeSearch = true
	}
	if s.SafeSearch && !s.SafeSearchEnabled {
		s.SafeSearchEnabled = true
	}
	if s.BlockDoHDot && !s.BlockDoH {
		s.BlockDoH = true
	}
	if s.BlockDoH && !s.BlockDoHDot {
		s.BlockDoHDot = true
	}
	m.settings = s
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) ListPolicies() []Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Policy, len(m.policies))
	for i, p := range m.policies {
		if len(p.Categories) == 0 && len(p.BlockedCategories) > 0 {
			p.Categories = p.BlockedCategories
		}
		if len(p.BlockedCategories) == 0 && len(p.Categories) > 0 {
			p.BlockedCategories = p.Categories
		}
		if len(p.TargetSubnets) == 0 && len(p.Targets) > 0 {
			p.TargetSubnets = p.Targets
		}
		res[i] = p
	}
	return res
}

func (m *Manager) SavePolicy(p Policy) error {
	m.mu.Lock()
	if p.ID == "" {
		p.ID = fmt.Sprintf("wf-pol-%d", time.Now().UnixNano())
	}
	if len(p.BlockedCategories) == 0 && len(p.Categories) > 0 {
		p.BlockedCategories = p.Categories
	} else if len(p.Categories) == 0 && len(p.BlockedCategories) > 0 {
		p.Categories = p.BlockedCategories
	}
	if len(p.Targets) == 0 {
		for _, sub := range p.TargetSubnets {
			sub = strings.TrimSpace(sub)
			if sub != "" {
				p.Targets = append(p.Targets, sub)
			}
		}
		for _, iface := range p.TargetInterfaces {
			iface = strings.TrimSpace(iface)
			if iface != "" {
				p.Targets = append(p.Targets, iface)
			}
		}
	}
	if len(p.Targets) == 0 {
		p.Targets = []string{"*"}
	}
	if len(p.TargetSubnets) == 0 {
		p.TargetSubnets = p.Targets
	}
	found := false
	for i, existing := range m.policies {
		if existing.ID == p.ID {
			m.policies[i] = p
			found = true
			break
		}
	}
	if !found {
		m.policies = append(m.policies, p)
	}
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) DeletePolicy(id string) error {
	m.mu.Lock()
	newPols := make([]Policy, 0, len(m.policies))
	for _, p := range m.policies {
		if p.ID != id {
			newPols = append(newPols, p)
		}
	}
	m.policies = newPols
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) ListCustomRules() []CustomRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]CustomRule, len(m.customRules))
	copy(res, m.customRules)
	return res
}

func (m *Manager) SaveCustomRule(r CustomRule) error {
	m.mu.Lock()
	if r.ID == "" {
		r.ID = fmt.Sprintf("wf-rule-%d", time.Now().UnixNano())
	}
	found := false
	for i, existing := range m.customRules {
		if existing.ID == r.ID {
			m.customRules[i] = r
			found = true
			break
		}
	}
	if !found {
		m.customRules = append(m.customRules, r)
	}
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) DeleteCustomRule(id string) error {
	m.mu.Lock()
	newRules := make([]CustomRule, 0, len(m.customRules))
	for _, r := range m.customRules {
		if r.ID != id {
			newRules = append(newRules, r)
		}
	}
	m.customRules = newRules
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) UpdateFeeds() (map[string]int, error) {
	// Remote feeds mapping (Community high quality feeds)
	feeds := map[string]string{
		"adult":        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
		"gambling":     "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts",
		"malware":      "https://urlhaus.abuse.ch/downloads/hostfile/",
		"ads_trackers": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
	}

	results := make(map[string]int)
	for catID, url := range feeds {
		count, err := DownloadFeed(catID, url)
		if err == nil {
			results[catID] = count
		} else {
			log.Printf("[WebFilter] Error downloading feed for %s: %v", catID, err)
		}
	}

	m.mu.Lock()
	m.settings.LastUpdate = time.Now().Format("2006-01-02 15:04:05")
	m.mu.Unlock()

	_ = m.Apply()
	return results, nil
}
