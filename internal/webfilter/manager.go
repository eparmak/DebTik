package webfilter

import (
	"bufio"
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
	Settings     WebFilterSettings `json:"settings"`
	Policies     []Policy          `json:"policies"`
	CustomRules  []CustomRule      `json:"custom_rules"`
	CustomGroups []CustomGroup     `json:"custom_groups,omitempty"`
}

type Manager struct {
	mu             sync.RWMutex
	settings       WebFilterSettings
	policies       []Policy
	customRules    []CustomRule
	customGroups   []CustomGroup
	trie           *DomainTrie
	server         *DNSServer
	recentBlocks   *RecentBlockCache
	logs           []LogEntry
	blockedLogs    []LogEntry
	logMu          sync.RWMutex
	queriesTotal   uint64
	queriesBlocked uint64

	feedMu       sync.RWMutex
	feedProgress FeedSyncProgress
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
			BlockDoH:            false,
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
		customRules:  []CustomRule{},
		customGroups: []CustomGroup{},
		logs:         make([]LogEntry, 0, MaxLogs),
		blockedLogs:  make([]LogEntry, 0, MaxLogs),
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
		if cfg.CustomGroups != nil {
			m.customGroups = cfg.CustomGroups
		}
	}
}

func (m *Manager) saveLocked() error {
	_ = os.MkdirAll(filepath.Dir(ConfigFile), 0755)

	cfg := ConfigData{
		Settings:     m.settings,
		Policies:     m.policies,
		CustomRules:  m.customRules,
		CustomGroups: m.customGroups,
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

	// Load custom groups into Trie
	for _, grp := range m.customGroups {
		domains, err := LoadCategoryDomains(grp.ID)
		if err != nil || len(domains) == 0 {
			domains = grp.Domains
		}
		for _, d := range domains {
			m.trie.Insert(d, grp.ID)
		}
		totalLoaded += len(domains)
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

	// Append custom groups as categories
	for _, grp := range m.customGroups {
		cnt := len(grp.Domains)
		domains, err := LoadCategoryDomains(grp.ID)
		if err == nil && len(domains) > 0 {
			cnt = len(domains)
		}
		totalDomains += cnt
		categories = append(categories, CategoryInfo{
			ID:          grp.ID,
			Name:        grp.Name,
			Description: grp.Description,
			Icon:        grp.Icon,
			DomainCount: cnt,
			Custom:      true,
		})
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
		targets := p.Targets
		if len(targets) == 0 {
			targets = p.TargetSubnets
		}
		if len(targets) == 0 {
			if defaultPolicy == nil {
				defaultPolicy = p
			}
			continue
		}
		for _, target := range targets {
			target = strings.TrimSpace(target)
			if target == "*" || target == "all" || target == "0.0.0.0/0" || target == "" {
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

	cats := p.BlockedCategories
	if len(cats) == 0 {
		cats = p.Categories
	}
	for _, blocked := range cats {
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

// -------------------------------------------------------------
// Custom Domain Groups / User Lists
// -------------------------------------------------------------

func (m *Manager) ListCustomGroups() []CustomGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	groups := make([]CustomGroup, len(m.customGroups))
	copy(groups, m.customGroups)
	return groups
}

func (m *Manager) GetCustomGroup(id string) (*CustomGroup, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, g := range m.customGroups {
		if g.ID == id {
			return &g, nil
		}
	}
	return nil, fmt.Errorf("group not found: %s", id)
}

func (m *Manager) SaveCustomGroup(g CustomGroup) (*CustomGroup, error) {
	m.mu.Lock()
	if g.ID == "" {
		g.ID = fmt.Sprintf("grp-%d", time.Now().Unix())
	}
	if g.Icon == "" {
		g.Icon = "📁"
	}
	if g.CreatedAt == "" {
		g.CreatedAt = time.Now().Format(time.RFC3339)
	}
	g.UpdatedAt = time.Now().Format(time.RFC3339)

	// Clean & deduplicate domains
	cleanDomains := make([]string, 0, len(g.Domains))
	seen := make(map[string]struct{})
	for _, raw := range g.Domains {
		d := normalizeDomain(raw)
		if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
			if _, exists := seen[d]; !exists {
				seen[d] = struct{}{}
				cleanDomains = append(cleanDomains, d)
			}
		}
	}
	g.Domains = cleanDomains

	// Write to category file
	_ = os.MkdirAll(CategoriesDir, 0755)
	filePath := filepath.Join(CategoriesDir, g.ID+".txt")
	content := strings.Join(g.Domains, "\n")
	if len(g.Domains) > 0 {
		content += "\n"
	}
	if err := os.WriteFile(filePath, []byte(content), 0644); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("writing group domains file: %w", err)
	}

	found := false
	for i, existing := range m.customGroups {
		if existing.ID == g.ID {
			m.customGroups[i] = g
			found = true
			break
		}
	}
	if !found {
		m.customGroups = append(m.customGroups, g)
	}
	m.mu.Unlock()

	if err := m.Apply(); err != nil {
		return nil, err
	}
	return &g, nil
}

func (m *Manager) DeleteCustomGroup(id string) error {
	m.mu.Lock()
	newGroups := make([]CustomGroup, 0, len(m.customGroups))
	for _, g := range m.customGroups {
		if g.ID != id {
			newGroups = append(newGroups, g)
		}
	}
	m.customGroups = newGroups

	// Remove id from any policy
	for i := range m.policies {
		p := &m.policies[i]
		newCats := make([]string, 0, len(p.BlockedCategories))
		for _, cat := range p.BlockedCategories {
			if cat != id {
				newCats = append(newCats, cat)
			}
		}
		p.BlockedCategories = newCats
		p.Categories = newCats
	}

	// Remove file
	_ = os.Remove(filepath.Join(CategoriesDir, id+".txt"))
	m.mu.Unlock()

	return m.Apply()
}

func (m *Manager) GetCategoryDisplayName(catID string) string {
	for _, c := range BuiltinCategories {
		if c.ID == catID {
			return c.Name
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, g := range m.customGroups {
		if g.ID == catID {
			return g.Name
		}
	}
	return catID
}

func (m *Manager) SearchDomains(query string, limit int) []DomainSearchResult {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}

	catNameMap := make(map[string]string)
	for _, c := range BuiltinCategories {
		catNameMap[c.ID] = c.Name
	}
	m.mu.RLock()
	for _, g := range m.customGroups {
		catNameMap[g.ID] = g.Name
	}
	m.mu.RUnlock()

	var results []DomainSearchResult
	seen := make(map[string]struct{})

	entries, err := os.ReadDir(CategoriesDir)
	if err != nil {
		return results
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".txt") {
			continue
		}
		catID := strings.TrimSuffix(entry.Name(), ".txt")
		catName := catNameMap[catID]
		if catName == "" {
			catName = catID
		}

		filePath := filepath.Join(CategoriesDir, entry.Name())
		f, err := os.Open(filePath)
		if err != nil {
			continue
		}

		scanner := bufio.NewScanner(f)
		buf := make([]byte, 1024*1024)
		scanner.Buffer(buf, 10*1024*1024)

		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) > 1 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
				line = fields[1]
			}
			d := normalizeDomain(line)
			if strings.Contains(d, query) {
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					results = append(results, DomainSearchResult{
						Domain:       d,
						Category:     catID,
						CategoryName: catName,
					})
					if len(results) >= limit {
						f.Close()
						return results
					}
				}
			}
		}
		f.Close()
	}

	return results
}

func (m *Manager) GetCategoryDomainsPaginated(catID string, page, limit int, search string) ([]string, int, error) {
	domains, err := LoadCategoryDomains(catID)
	if err != nil {
		m.mu.RLock()
		for _, g := range m.customGroups {
			if g.ID == catID {
				domains = g.Domains
				err = nil
				break
			}
		}
		m.mu.RUnlock()
		if err != nil {
			return nil, 0, err
		}
	}

	search = strings.ToLower(strings.TrimSpace(search))
	filtered := make([]string, 0, len(domains))
	for _, d := range domains {
		if search == "" || strings.Contains(strings.ToLower(d), search) {
			filtered = append(filtered, d)
		}
	}

	total := len(filtered)
	if limit <= 0 {
		limit = 100
	}
	if page <= 0 {
		page = 1
	}

	start := (page - 1) * limit
	if start >= total {
		return []string{}, total, nil
	}
	end := start + limit
	if end > total {
		end = total
	}

	return filtered[start:end], total, nil
}

// GetFeedSyncProgress returns the current threat feed synchronization status
func (m *Manager) GetFeedSyncProgress() FeedSyncProgress {
	m.feedMu.RLock()
	defer m.feedMu.RUnlock()
	return m.feedProgress
}

// UpdateFeeds synchronizes threat intelligence feeds across all built-in categories
func (m *Manager) UpdateFeeds() (map[string]int, error) {
	m.feedMu.Lock()
	if m.feedProgress.Running {
		m.feedMu.Unlock()
		return nil, fmt.Errorf("feed synchronization already in progress")
	}

	totalSources := 0
	var categories []CategorySyncInfo
	for _, cat := range DefaultCategoryFeeds {
		totalSources += len(cat.Sources)
		var srcInfos []FeedSourceInfo
		for _, src := range cat.Sources {
			srcInfos = append(srcInfos, FeedSourceInfo{
				Name:   src.Name,
				URL:    src.URL,
				Status: "pending",
			})
		}
		categories = append(categories, CategorySyncInfo{
			CategoryID:   cat.CategoryID,
			CategoryName: cat.CategoryName,
			Icon:         cat.Icon,
			Status:       "pending",
			TotalDomains: 0,
			Sources:      srcInfos,
		})
	}

	m.feedProgress = FeedSyncProgress{
		Running:      true,
		StartedAt:    time.Now().Format("2006-01-02 15:04:05"),
		FinishedAt:   "",
		TotalDomains: 0,
		Percent:      0,
		Categories:   categories,
		Logs: []string{
			fmt.Sprintf("[%s] Threat Feed Synchronizer started. Tracking %d categories and %d intelligence sources.",
				time.Now().Format("15:04:05"), len(DefaultCategoryFeeds), totalSources),
		},
	}
	m.feedMu.Unlock()

	completedSources := 0
	results := make(map[string]int)
	anyFailure := false

	for catIdx, cat := range DefaultCategoryFeeds {
		m.feedMu.Lock()
		m.feedProgress.CurrentCat = cat.CategoryID
		m.feedProgress.Categories[catIdx].Status = "syncing"
		m.feedProgress.Logs = append(m.feedProgress.Logs,
			fmt.Sprintf("[%s] [%s] Starting category synchronization...", time.Now().Format("15:04:05"), cat.CategoryName))
		m.feedMu.Unlock()

		tmpFile := filepath.Join(CategoriesDir, cat.CategoryID+".txt.tmp")
		out, err := os.Create(tmpFile)
		if err != nil {
			anyFailure = true
			m.feedMu.Lock()
			m.feedProgress.Categories[catIdx].Status = "error"
			m.feedProgress.Logs = append(m.feedProgress.Logs,
				fmt.Sprintf("[%s] ❌ Could not create temporary file for %s: %v", time.Now().Format("15:04:05"), cat.CategoryID, err))
			m.feedMu.Unlock()
			continue
		}

		w := bufio.NewWriter(out)
		seen := make(map[string]struct{})

		// Include built-in starter domains
		if starters, ok := DefaultStarterDomains[cat.CategoryID]; ok {
			for _, s := range starters {
				d := normalizeDomain(s)
				if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
					if _, exists := seen[d]; !exists {
						seen[d] = struct{}{}
						_, _ = w.WriteString(d + "\n")
					}
				}
			}
		}

		sourceFailed := false
		for srcIdx, src := range cat.Sources {
			m.feedMu.Lock()
			m.feedProgress.CurrentFeed = src.Name
			m.feedProgress.Categories[catIdx].Sources[srcIdx].Status = "syncing"
			m.feedProgress.Logs = append(m.feedProgress.Logs,
				fmt.Sprintf("[%s] [%s] Fetching source: %s...", time.Now().Format("15:04:05"), cat.CategoryName, src.Name))
			m.feedMu.Unlock()

			t0 := time.Now()
			added, fetchErr := DownloadSourceStream(w, seen, src.URL)
			elapsedMs := time.Since(t0).Milliseconds()

			completedSources++
			percent := 0
			if totalSources > 0 {
				percent = int((completedSources * 90) / totalSources)
			}

			m.feedMu.Lock()
			m.feedProgress.Percent = percent
			if fetchErr != nil {
				sourceFailed = true
				m.feedProgress.Categories[catIdx].Sources[srcIdx].Status = "error"
				m.feedProgress.Categories[catIdx].Sources[srcIdx].Error = fetchErr.Error()
				m.feedProgress.Categories[catIdx].Sources[srcIdx].TimeMs = elapsedMs
				m.feedProgress.Logs = append(m.feedProgress.Logs,
					fmt.Sprintf("[%s] ⚠️ [%s] Failed %s (%dms): %v", time.Now().Format("15:04:05"), cat.CategoryName, src.Name, elapsedMs, fetchErr))
			} else {
				m.feedProgress.Categories[catIdx].Sources[srcIdx].Status = "done"
				m.feedProgress.Categories[catIdx].Sources[srcIdx].Domains = added
				m.feedProgress.Categories[catIdx].Sources[srcIdx].TimeMs = elapsedMs
				m.feedProgress.Logs = append(m.feedProgress.Logs,
					fmt.Sprintf("[%s] ✅ [%s] %s: +%d domains (%dms)", time.Now().Format("15:04:05"), cat.CategoryName, src.Name, added, elapsedMs))
			}
			m.feedMu.Unlock()
		}

		flushErr := w.Flush()
		closeErr := out.Close()
		if flushErr != nil || closeErr != nil {
			sourceFailed = true
		}
		catTotal := len(seen)
		if !sourceFailed && cat.CategoryID == "gaming" {
			gambling, err := LoadCategoryDomains("gambling")
			if err != nil {
				sourceFailed = true
			} else {
				catTotal, err = filterOverlappingDomains(tmpFile, gambling)
				if err != nil {
					sourceFailed = true
				}
			}
		}
		if sourceFailed || catTotal == 0 {
			anyFailure = true
			_ = os.Remove(tmpFile)
			m.feedMu.Lock()
			m.feedProgress.Categories[catIdx].Status = "error"
			m.feedProgress.Logs = append(m.feedProgress.Logs, fmt.Sprintf("[%s] [%s] Feed update failed; retaining existing category file", time.Now().Format("15:04:05"), cat.CategoryName))
			m.feedMu.Unlock()
			continue
		}
		destFile := filepath.Join(CategoriesDir, cat.CategoryID+".txt")
		if err := os.Rename(tmpFile, destFile); err != nil {
			anyFailure = true
			_ = os.Remove(tmpFile)
			m.feedMu.Lock()
			m.feedProgress.Categories[catIdx].Status = "error"
			m.feedProgress.Logs = append(m.feedProgress.Logs, fmt.Sprintf("[%s] [%s] Cannot replace category file: %v", time.Now().Format("15:04:05"), cat.CategoryName, err))
			m.feedMu.Unlock()
			continue
		}

		results[cat.CategoryID] = catTotal

		m.feedMu.Lock()
		m.feedProgress.Categories[catIdx].Status = "done"
		m.feedProgress.Categories[catIdx].TotalDomains = catTotal
		m.feedProgress.TotalDomains += catTotal
		m.feedProgress.Logs = append(m.feedProgress.Logs,
			fmt.Sprintf("[%s] 📁 [%s] Category complete with %d deduplicated domains", time.Now().Format("15:04:05"), cat.CategoryName, catTotal))
		m.feedMu.Unlock()
	}

	m.feedMu.Lock()
	m.feedProgress.CurrentCat = ""
	m.feedProgress.CurrentFeed = "Compiling into In-Memory Domain Trie..."
	m.feedProgress.Percent = 95
	m.feedProgress.Logs = append(m.feedProgress.Logs,
		fmt.Sprintf("[%s] 🔄 Compiling and activating domains in memory Trie...", time.Now().Format("15:04:05")))
	m.feedMu.Unlock()

	if !anyFailure {
		m.mu.Lock()
		m.settings.LastUpdate = time.Now().Format("2006-01-02 15:04:05")
		m.mu.Unlock()
	}

	if err := m.Apply(); err != nil {
		anyFailure = true
		m.feedMu.Lock()
		m.feedProgress.Logs = append(m.feedProgress.Logs, fmt.Sprintf("[%s] Could not apply updated categories: %v", time.Now().Format("15:04:05"), err))
		m.feedMu.Unlock()
	}

	// If service is disabled, Trie might not have reloaded via Apply
	m.mu.RLock()
	enabled := m.settings.Enabled
	m.mu.RUnlock()
	if !enabled {
		m.mu.Lock()
		if m.trie == nil {
			m.trie = NewDomainTrie()
		} else {
			m.trie.Clear()
		}
		for _, cat := range BuiltinCategories {
			domains, err := LoadCategoryDomains(cat.ID)
			if err == nil {
				for _, d := range domains {
					m.trie.Insert(d, cat.ID)
				}
			}
		}
		m.mu.Unlock()
	}

	trieTotal := 0
	if m.trie != nil {
		trieTotal = m.trie.Count()
	}

	m.feedMu.Lock()
	m.feedProgress.Running = false
	m.feedProgress.Percent = 100
	m.feedProgress.CurrentFeed = ""
	m.feedProgress.TotalDomains = trieTotal
	m.feedProgress.FinishedAt = time.Now().Format("2006-01-02 15:04:05")
	m.feedProgress.Logs = append(m.feedProgress.Logs,
		fmt.Sprintf("[%s] Feed synchronization finished; inspect category statuses. Trie active with %d unique domains.",
			time.Now().Format("15:04:05"), trieTotal))
	m.feedMu.Unlock()

	if anyFailure {
		return results, fmt.Errorf("one or more category feeds failed; existing files were retained for failed categories")
	}
	return results, nil
}
