package webfilter

import "time"

// WebFilterSettings represents global web filtering configuration
type WebFilterSettings struct {
	Enabled             bool     `json:"enabled"`
	ListenPort          int      `json:"listen_port"`           // Default 5354
	UpstreamDNS         string   `json:"upstream_dns"`          // Default 127.0.0.1:53
	BlockedAction       string   `json:"blocked_action"`        // "blockpage" (DebTik Block Page), "sinkhole" (0.0.0.0), or "nxdomain"
	BlockPageIP         string   `json:"block_page_ip,omitempty"` // Custom IP redirect for block page (empty = auto-detect)
	SafeSearch          bool     `json:"safe_search"`                      // Enforce SafeSearch for Google, Bing, YouTube, DuckDuckGo
	SafeSearchEnabled   bool     `json:"safesearch_enabled,omitempty"`     // Frontend alias for SafeSearch
	BlockDoH            bool     `json:"block_doh"`                        // Block outgoing port 853 & DoH canaries
	BlockDoHDot         bool     `json:"block_doh_dot,omitempty"`          // Frontend alias for BlockDoH
	InterceptInterfaces []string `json:"intercept_interfaces"`  // Interfaces to redirect to filter (e.g. "HomeNet")
	InterceptSubnets    []string `json:"intercept_subnets"`     // Subnets to redirect (e.g. "192.168.130.0/24")
	BypassIPs           []string `json:"bypass_ips"`            // IPs that bypass web filter
	AutoUpdateFeeds     bool     `json:"auto_update_feeds"`
	UpdateInterval      string   `json:"update_interval"`       // "daily" or "weekly"
	LastUpdate          string   `json:"last_update,omitempty"`
}

// Policy defines filtering rules for specific clients/interfaces
type Policy struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Priority          int      `json:"priority"`
	Enabled           bool     `json:"enabled"`
	Targets           []string `json:"targets"`                      // Interfaces, subnets, or client IPs
	TargetSubnets     []string `json:"target_subnets,omitempty"`     // Subnets or client IPs
	TargetInterfaces  []string `json:"target_interfaces,omitempty"`  // Interfaces
	BlockedCategories []string `json:"blocked_categories"`           // Category IDs, e.g. ["adult", "gambling"]
	Categories        []string `json:"categories,omitempty"`         // Frontend alias for BlockedCategories
	ScheduleEnabled   bool     `json:"schedule_enabled"`
	ScheduleDays      []int    `json:"schedule_days"`                // 0=Sun, 1=Mon, ..., 6=Sat
	ScheduleStart     string   `json:"schedule_start"`               // "08:00"
	ScheduleEnd       string   `json:"schedule_end"`                 // "16:00"
	Comment           string   `json:"comment,omitempty"`
}

// CustomRule represents an explicit domain whitelist or blacklist entry
type CustomRule struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`             // e.g. "tiktok.com" or "*.tiktok.com"
	Type     string `json:"type"`               // "allow" (whitelist) or "block" (blacklist)
	Comment  string `json:"comment,omitempty"`
	Enabled  bool   `json:"enabled"`
}

// CustomGroup represents a user-created domain group / custom category
type CustomGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	Domains     []string `json:"domains"`
	CreatedAt   string   `json:"created_at,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
}

// DomainSearchResult represents a match when searching across category files
type DomainSearchResult struct {
	Domain       string `json:"domain"`
	Category     string `json:"category"`
	CategoryName string `json:"category_name"`
}

// CategoryInfo provides metadata and count for a category
type CategoryInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Icon        string `json:"icon"`
	DomainCount int    `json:"domain_count"`
	Custom      bool   `json:"custom"`
}

// LogEntry records a DNS query event
type LogEntry struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client_ip"`
	Domain     string    `json:"domain"`
	Category   string    `json:"category,omitempty"`
	Policy     string    `json:"policy,omitempty"`
	PolicyName string    `json:"policy_name,omitempty"` // Frontend alias
	Action     string    `json:"action"`                // "blocked" or "allowed"
	Reason     string    `json:"reason"`                // "category", "blacklist", "whitelist", "safesearch", "normal"
}

// FeedSourceInfo tracks live sync telemetry for an individual feed URL
type FeedSourceInfo struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Status  string `json:"status"` // "pending", "syncing", "done", "error"
	Domains int    `json:"domains"`
	Error   string `json:"error,omitempty"`
	TimeMs  int64  `json:"time_ms"`
}

// CategorySyncInfo tracks sync progress for a category
type CategorySyncInfo struct {
	CategoryID   string           `json:"category_id"`
	CategoryName string           `json:"category_name"`
	Icon         string           `json:"icon"`
	Status       string           `json:"status"` // "pending", "syncing", "done", "error"
	TotalDomains int              `json:"total_domains"`
	Sources      []FeedSourceInfo `json:"sources"`
}

// FeedSyncProgress tracks global threat feed synchronization
type FeedSyncProgress struct {
	Running      bool               `json:"running"`
	StartedAt    string             `json:"started_at,omitempty"`
	FinishedAt   string             `json:"finished_at,omitempty"`
	TotalDomains int                `json:"total_domains"`
	CurrentCat   string             `json:"current_category,omitempty"`
	CurrentFeed  string             `json:"current_feed,omitempty"`
	Percent      int                `json:"percent"`
	Categories   []CategorySyncInfo `json:"categories"`
	Logs         []string           `json:"logs"`
}

// WebFilterStatus provides live operational telemetry
type WebFilterStatus struct {
	Running        bool           `json:"running"`
	Port           int            `json:"port"`
	TotalDomains   int            `json:"total_domains"`
	ActivePolicies int            `json:"active_policies"`
	QueriesTotal   uint64         `json:"queries_total"`
	QueriesBlocked uint64         `json:"queries_blocked"`
	Categories     []CategoryInfo `json:"categories"`
}
