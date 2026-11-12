package firewall

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// AppSyncSourceInfo tracks live sync telemetry for an individual remote feed
type AppSyncSourceInfo struct {
	Name    string `json:"name"`
	AppID   string `json:"app_id"`
	URL     string `json:"url"`
	Status  string `json:"status"` // "pending", "syncing", "done", "error"
	Subnets int    `json:"subnets"`
	Error   string `json:"error,omitempty"`
	TimeMs  int64  `json:"time_ms"`
}

// AppCategorySyncInfo tracks sync progress for a category of applications
type AppCategorySyncInfo struct {
	CategoryID   string              `json:"category_id"`
	CategoryName string              `json:"category_name"`
	Icon         string              `json:"icon"`
	Status       string              `json:"status"` // "pending", "syncing", "done", "error"
	TotalSubnets int                 `json:"total_subnets"`
	Sources      []AppSyncSourceInfo `json:"sources"`
}

// AppSyncProgress tracks global application intelligence synchronization
type AppSyncProgress struct {
	Running      bool                  `json:"running"`
	StartedAt    string                `json:"started_at,omitempty"`
	FinishedAt   string                `json:"finished_at,omitempty"`
	TotalSubnets int                   `json:"total_subnets"`
	TotalApps    int                   `json:"total_apps"`
	CurrentApp   string                `json:"current_app,omitempty"`
	CurrentCat   string                `json:"current_category,omitempty"`
	Percent      int                   `json:"percent"`
	Categories   []AppCategorySyncInfo `json:"categories"`
	Logs         []string              `json:"logs"`
}

// AppFeedSourceDef defines a remote feed source for updating application CIDRs
type AppFeedSourceDef struct {
	Name   string
	AppID  string
	URL    string
	Format string // "cidr_lines", "ip_lines", "github_meta", "aws_json", "google_json", "fastly_json"
}

// AppFeedCategoryDef groups feed sources by category
type AppFeedCategoryDef struct {
	CategoryID   string
	CategoryName string
	Icon         string
	Sources      []AppFeedSourceDef
}

var DefaultAppFeedCategories = []AppFeedCategoryDef{
	{
		CategoryID:   "messaging",
		CategoryName: "Messaging & VoIP",
		Icon:         "💬",
		Sources: []AppFeedSourceDef{
			{Name: "Telegram Official IP Ranges", AppID: "telegram", URL: "https://core.telegram.org/resources/cidr.txt", Format: "cidr_lines"},
		},
	},
	{
		CategoryID:   "cloud_storage",
		CategoryName: "Cloud Platforms & Infrastructure",
		Icon:         "☁️",
		Sources: []AppFeedSourceDef{
			{Name: "Cloudflare Global IPv4 Ranges", AppID: "cloudflare", URL: "https://www.cloudflare.com/ips-v4", Format: "cidr_lines"},
			{Name: "GitHub Operations & Webhook IPs", AppID: "github", URL: "https://api.github.com/meta", Format: "github_meta"},
			{Name: "Google Cloud Global IP Ranges", AppID: "gcp", URL: "https://www.gstatic.com/ipranges/cloud.json", Format: "google_json"},
			{Name: "AWS Global CloudFront & EC2 Ranges", AppID: "aws", URL: "https://ip-ranges.amazonaws.com/ip-ranges.json", Format: "aws_json"},
			{Name: "Fastly Public Edge Delivery IPs", AppID: "reddit", URL: "https://api.fastly.com/public-ip-list", Format: "fastly_json"},
		},
	},
	{
		CategoryID:   "vpn_proxy",
		CategoryName: "VPNs, Privacy & Anonymizers",
		Icon:         "🛡️",
		Sources: []AppFeedSourceDef{
			{Name: "Tor Network Live Exit Node Relays", AppID: "tor", URL: "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst", Format: "ip_lines"},
			{Name: "FireHOL Tor Exit Relays Database", AppID: "tor", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/tor_exits.ipset", Format: "ip_lines"},
		},
	},
	{
		CategoryID:   "network_services",
		CategoryName: "Network Protocols & DNS",
		Icon:         "🌐",
		Sources: []AppFeedSourceDef{
			{Name: "Encrypted DoH/DoT Public Resolvers", AppID: "doh_dot", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt", Format: "ip_lines"},
		},
	},
	{
		CategoryID:   "remote_access",
		CategoryName: "Remote Access & C2 Frameworks",
		Icon:         "💻",
		Sources: []AppFeedSourceDef{
			{Name: "C2 Frameworks Intelligence Tracker", AppID: "anydesk", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/c2_tracker.ipset", Format: "ip_lines"},
		},
	},
}

func downloadAndExtractSubnets(feedURL string, format string) ([]string, error) {
	client := &http.Client{Timeout: 35 * time.Second}
	req, err := http.NewRequest("GET", feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DebTik-AppControl/1.0 (+https://debtik.local)")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", feedURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 15*1024*1024))
	if err != nil {
		return nil, err
	}

	var results []string
	seen := make(map[string]bool)

	addCIDR := func(cidr string) {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" || strings.HasPrefix(cidr, "#") || strings.HasPrefix(cidr, "!") || strings.HasPrefix(cidr, ";") {
			return
		}
		if !strings.Contains(cidr, "/") {
			ip := net.ParseIP(cidr)
			if ip != nil && ip.To4() != nil {
				cidr = cidr + "/32"
			} else {
				return
			}
		}
		_, _, err := net.ParseCIDR(cidr)
		if err == nil {
			if !seen[cidr] {
				seen[cidr] = true
				results = append(results, cidr)
			}
		}
	}

	switch format {
	case "cidr_lines", "ip_lines":
		scanner := bufio.NewScanner(strings.NewReader(string(bodyBytes)))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) > 0 {
				addCIDR(parts[0])
			}
		}
	case "github_meta":
		var meta struct {
			Hooks    []string `json:"hooks"`
			Web      []string `json:"web"`
			API      []string `json:"api"`
			Git      []string `json:"git"`
			Packages []string `json:"packages"`
		}
		if err := json.Unmarshal(bodyBytes, &meta); err == nil {
			for _, s := range meta.Hooks {
				addCIDR(s)
			}
			for _, s := range meta.Web {
				addCIDR(s)
			}
			for _, s := range meta.API {
				addCIDR(s)
			}
			for _, s := range meta.Git {
				addCIDR(s)
			}
			for _, s := range meta.Packages {
				addCIDR(s)
			}
		}
	case "aws_json":
		var awsData struct {
			Prefixes []struct {
				IPPrefix string `json:"ip_prefix"`
				Service  string `json:"service"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(bodyBytes, &awsData); err == nil {
			for _, p := range awsData.Prefixes {
				if p.Service == "CLOUDFRONT" || p.Service == "EC2" || p.Service == "AMAZON" {
					addCIDR(p.IPPrefix)
				}
			}
		}
	case "google_json":
		var gData struct {
			Prefixes []struct {
				IPv4Prefix string `json:"ipv4Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(bodyBytes, &gData); err == nil {
			for _, p := range gData.Prefixes {
				addCIDR(p.IPv4Prefix)
			}
		}
	case "fastly_json":
		var fData struct {
			Addresses []string `json:"addresses"`
		}
		if err := json.Unmarshal(bodyBytes, &fData); err == nil {
			for _, a := range fData.Addresses {
				addCIDR(a)
			}
		}
	}

	return results, nil
}

// GetSyncProgress returns current application intelligence sync progress
func (m *ApplicationManager) GetSyncProgress() AppSyncProgress {
	m.syncMu.RLock()
	defer m.syncMu.RUnlock()
	return m.syncProgress
}

// UpdateApplications synchronizes remote intelligence feeds for applications
func (m *ApplicationManager) UpdateApplications() (map[string]int, error) {
	m.syncMu.Lock()
	if m.syncProgress.Running {
		m.syncMu.Unlock()
		return nil, fmt.Errorf("application synchronization already in progress")
	}

	totalSources := 0
	var categories []AppCategorySyncInfo
	for _, cat := range DefaultAppFeedCategories {
		totalSources += len(cat.Sources)
		var srcInfos []AppSyncSourceInfo
		for _, src := range cat.Sources {
			srcInfos = append(srcInfos, AppSyncSourceInfo{
				Name:    src.Name,
				AppID:   src.AppID,
				URL:     src.URL,
				Status:  "pending",
				Subnets: 0,
			})
		}
		categories = append(categories, AppCategorySyncInfo{
			CategoryID:   cat.CategoryID,
			CategoryName: cat.CategoryName,
			Icon:         cat.Icon,
			Status:       "pending",
			TotalSubnets: 0,
			Sources:      srcInfos,
		})
	}

	m.mu.RLock()
	totalAppsCount := len(m.applications)
	m.mu.RUnlock()

	m.syncProgress = AppSyncProgress{
		Running:      true,
		StartedAt:    time.Now().Format("2006-01-02 15:04:05"),
		FinishedAt:   "",
		TotalSubnets: 0,
		TotalApps:    totalAppsCount,
		Percent:      0,
		Categories:   categories,
		Logs: []string{
			fmt.Sprintf("[%s] Application Control Intelligence Synchronizer started. Tracking %d categories across %d remote sources.",
				time.Now().Format("15:04:05"), len(DefaultAppFeedCategories), totalSources),
		},
	}
	m.syncMu.Unlock()

	completedSources := 0
	results := make(map[string]int)

	for catIdx, cat := range DefaultAppFeedCategories {
		m.syncMu.Lock()
		m.syncProgress.CurrentCat = cat.CategoryID
		m.syncProgress.Categories[catIdx].Status = "syncing"
		m.syncProgress.Logs = append(m.syncProgress.Logs,
			fmt.Sprintf("[%s] [%s] Starting category CIDR synchronization...", time.Now().Format("15:04:05"), cat.CategoryName))
		m.syncMu.Unlock()

		catSubnets := 0

		for srcIdx, src := range cat.Sources {
			m.syncMu.Lock()
			m.syncProgress.CurrentApp = src.Name
			m.syncProgress.Categories[catIdx].Sources[srcIdx].Status = "syncing"
			m.syncProgress.Logs = append(m.syncProgress.Logs,
				fmt.Sprintf("[%s] [%s] Fetching intelligence feed: %s...", time.Now().Format("15:04:05"), cat.CategoryName, src.Name))
			m.syncMu.Unlock()

			t0 := time.Now()
			subnets, err := downloadAndExtractSubnets(src.URL, src.Format)
			elapsedMs := time.Since(t0).Milliseconds()

			completedSources++
			percent := 0
			if totalSources > 0 {
				percent = int((completedSources * 90) / totalSources)
			}

			m.syncMu.Lock()
			m.syncProgress.Percent = percent
			if err != nil {
				m.syncProgress.Categories[catIdx].Sources[srcIdx].Status = "error"
				m.syncProgress.Categories[catIdx].Sources[srcIdx].Error = err.Error()
				m.syncProgress.Categories[catIdx].Sources[srcIdx].TimeMs = elapsedMs
				m.syncProgress.Logs = append(m.syncProgress.Logs,
					fmt.Sprintf("[%s] ⚠️ [%s] Failed %s (%dms): %v", time.Now().Format("15:04:05"), cat.CategoryName, src.Name, elapsedMs, err))
			} else {
				m.syncProgress.Categories[catIdx].Sources[srcIdx].Status = "done"
				m.syncProgress.Categories[catIdx].Sources[srcIdx].Subnets = len(subnets)
				m.syncProgress.Categories[catIdx].Sources[srcIdx].TimeMs = elapsedMs
				catSubnets += len(subnets)
				m.syncProgress.Logs = append(m.syncProgress.Logs,
					fmt.Sprintf("[%s] ✅ [%s] %s: +%d CIDRs (%dms)", time.Now().Format("15:04:05"), cat.CategoryName, src.Name, len(subnets), elapsedMs))

				// Merge into application
				if len(subnets) > 0 {
					m.mu.Lock()
					for i, app := range m.applications {
						if app.ID == src.AppID {
							subMap := make(map[string]bool)
							for _, s := range app.Subnets {
								subMap[s] = true
							}
							for _, s := range subnets {
								if !subMap[s] {
									subMap[s] = true
									m.applications[i].Subnets = append(m.applications[i].Subnets, s)
								}
							}
							break
						}
					}
					m.mu.Unlock()
				}
			}
			m.syncMu.Unlock()
		}

		results[cat.CategoryID] = catSubnets

		m.syncMu.Lock()
		m.syncProgress.Categories[catIdx].Status = "done"
		m.syncProgress.Categories[catIdx].TotalSubnets = catSubnets
		m.syncProgress.TotalSubnets += catSubnets
		m.syncProgress.Logs = append(m.syncProgress.Logs,
			fmt.Sprintf("[%s] 📁 [%s] Category complete: %d CIDRs updated", time.Now().Format("15:04:05"), cat.CategoryName, catSubnets))
		m.syncMu.Unlock()
	}

	m.syncMu.Lock()
	m.syncProgress.CurrentCat = ""
	m.syncProgress.CurrentApp = "Synchronizing Kernel IPSets & Persistence..."
	m.syncProgress.Percent = 95
	m.syncProgress.Logs = append(m.syncProgress.Logs,
		fmt.Sprintf("[%s] 🔄 Applying updated subnets to Linux Kernel IPSets and saving to persistence...", time.Now().Format("15:04:05")))
	m.syncMu.Unlock()

	// Save to config file and sync kernel ipsets
	m.mu.Lock()
	_ = m.saveLocked()
	_ = m.syncIPSetsLocked()
	totalSubnetsInAllApps := 0
	for _, app := range m.applications {
		totalSubnetsInAllApps += len(app.Subnets)
	}
	m.mu.Unlock()

	m.syncMu.Lock()
	m.syncProgress.Running = false
	m.syncProgress.Percent = 100
	m.syncProgress.CurrentApp = ""
	m.syncProgress.TotalSubnets = totalSubnetsInAllApps
	m.syncProgress.FinishedAt = time.Now().Format("2006-01-02 15:04:05")
	m.syncProgress.Logs = append(m.syncProgress.Logs,
		fmt.Sprintf("[%s] 🎉 All Application Control intelligence feeds synchronized! %d total CIDR subnets active in kernel.",
			time.Now().Format("15:04:05"), totalSubnetsInAllApps))
	m.syncMu.Unlock()

	return results, nil
}
