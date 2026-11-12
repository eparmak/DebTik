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
		customGroups: []CustomGroup{},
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

func (m *Manager) UpdateFeeds() (map[string]int, error) {
	// Remote feeds mapping (Community high quality, active feeds)
	feeds := map[string][]string{
		"malware": {
			"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium.txt",
			"https://phishing.army/download/phishing_army_blocklist_extended.txt",
			"https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt",
		},
		"adult": {
			"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
			"https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt",
		},
		"gambling": {
			"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts",
			"https://raw.githubusercontent.com/blocklistproject/Lists/master/gambling.txt",
			"https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/gambling/domains",
		},
		"ads_trackers": {
			"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
			"https://raw.githubusercontent.com/blocklistproject/Lists/master/tracking.txt",
		},
		"social_media": {
			"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts",
			"https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/social_networks/domains",
		},
		"gaming": {
			"https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/games/domains",
			"https://raw.githubusercontent.com/neilio/online-games-blocklist/main/online-games-blocklist.txt",
		},
		"streaming": {
			"https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/audio-video/domains",
			"https://raw.githubusercontent.com/tammo2701/StreamNoAds/main/adblock-streaming-services",
		},
	}

	results := make(map[string]int)
	for catID, urls := range feeds {
		count, err := DownloadFeeds(catID, urls)
		if err == nil {
			results[catID] = count
		} else {
			log.Printf("[WebFilter] Error downloading feeds for %s: %v", catID, err)
		}
	}

	m.mu.Lock()
	m.settings.LastUpdate = time.Now().Format("2006-01-02 15:04:05")
	m.mu.Unlock()

	_ = m.Apply()
	return results, nil
}
