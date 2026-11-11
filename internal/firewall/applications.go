package firewall

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const ApplicationsConfigFile = "/etc/debtik/firewall_applications.json"

// Application represents an identifiable network application or service
type Application struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Group       string   `json:"group"`        // e.g. "social_media", "streaming", "messaging", "gaming", "p2p", "remote_access", "ai"
	Category    string   `json:"category"`     // Human friendly category name
	Description string   `json:"description"`
	ASNs        []int    `json:"asns,omitempty"`
	Subnets     []string `json:"subnets"`      // CIDR blocks (e.g. "91.108.4.0/22")
	Ports       []string `json:"ports,omitempty"` // e.g. "tcp:443", "udp:3478"
	Protocols   []string `json:"protocols,omitempty"`
	Custom      bool     `json:"custom"`
	Enabled     bool     `json:"enabled"`
}

// ApplicationGroup aggregates multiple applications together for policy rules
type ApplicationGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	AppIDs      []string `json:"app_ids"`
	Custom      bool     `json:"custom"`
}

type ApplicationsData struct {
	Applications []Application      `json:"applications"`
	Groups       []ApplicationGroup `json:"groups"`
}

// Built-in Enterprise Application Catalog with official ASNs & IP subnets
var BuiltinApplications = []Application{
	{
		ID:          "telegram",
		Name:        "Telegram",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "Telegram Messenger, Voice/Video Calls and MTProto Proxies",
		ASNs:        []int{44907, 62041, 62014, 59930},
		Subnets: []string{
			"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
			"91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "149.154.164.0/22",
			"149.154.168.0/22", "149.154.172.0/22", "185.76.151.0/24",
		},
		Ports:   []string{"tcp:443", "tcp:80", "tcp:8443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "whatsapp",
		Name:        "WhatsApp",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "WhatsApp Chats, Voice Calls and Media CDN",
		ASNs:        []int{32934},
		Subnets: []string{
			"157.240.0.0/16", "31.13.64.0/18", "69.171.224.0/19", "179.60.192.0/22",
			"185.60.216.0/22", "204.15.20.0/22", "102.132.96.0/20",
		},
		Ports:   []string{"tcp:443", "tcp:5222", "tcp:5223", "udp:3478", "udp:45395"},
		Enabled: true,
	},
	{
		ID:          "meta",
		Name:        "Facebook / Instagram",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Facebook, Instagram, Messenger and Meta Platforms",
		ASNs:        []int{32934},
		Subnets: []string{
			"157.240.0.0/16", "31.13.64.0/18", "69.171.224.0/19", "66.220.144.0/20",
			"69.63.176.0/20", "129.134.0.0/16", "185.60.216.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "tiktok",
		Name:        "TikTok",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "TikTok / ByteDance Video Streaming & CDN",
		ASNs:        []int{138699, 396986},
		Subnets: []string{
			"161.117.0.0/16", "143.204.0.0/16", "13.249.0.0/16", "99.84.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "netflix",
		Name:        "Netflix",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Netflix Streaming Service & Open Connect Appliance CDN",
		ASNs:        []int{2906, 40027},
		Subnets: []string{
			"198.38.96.0/19", "198.45.48.0/20", "23.246.0.0/18", "45.57.0.0/17",
			"37.77.184.0/21", "64.120.128.0/17", "66.197.128.0/17", "185.2.220.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "youtube",
		Name:        "YouTube",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "YouTube and Google Video CDN Infrastructure",
		ASNs:        []int{15169},
		Subnets: []string{
			"172.217.0.0/16", "142.250.0.0/16", "216.58.192.0/19", "173.194.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "spotify",
		Name:        "Spotify",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "Spotify Music Streaming and CDN Services",
		ASNs:        []int{8403},
		Subnets: []string{
			"35.186.224.0/19", "194.68.28.0/22", "193.182.8.0/21", "104.199.64.0/19",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:4070"},
		Enabled: true,
	},
	{
		ID:          "steam",
		Name:        "Steam",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Valve Steam Store, Client, Community & Game Servers",
		ASNs:        []int{32590},
		Subnets: []string{
			"208.64.200.0/22", "208.78.164.0/22", "162.254.192.0/21", "155.133.224.0/19",
		},
		Ports:   []string{"tcp:27015-27030", "udp:27000-27100", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "discord",
		Name:        "Discord",
		Group:       "messaging",
		Category:    "Messaging & Voice",
		Description: "Discord Messaging, Voice Channels, and Media CDN",
		ASNs:        []int{19994},
		Subnets: []string{
			"162.158.0.0/15", "66.22.192.0/18", "162.243.0.0/16",
		},
		Ports:   []string{"tcp:443", "udp:50000-65535"},
		Enabled: true,
	},
	{
		ID:          "bittorrent",
		Name:        "BitTorrent / P2P",
		Group:       "p2p",
		Category:    "File Sharing & P2P",
		Description: "BitTorrent Peer-to-Peer Protocol & Public DHT Networks",
		Subnets: []string{
			"67.215.224.0/19", "176.103.48.0/20", "185.125.190.0/24",
		},
		Ports:   []string{"tcp:6881-6889", "udp:6881-6889", "tcp:1337"},
		Enabled: true,
	},
	{
		ID:          "zoom",
		Name:        "Zoom",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Zoom Video Meetings and Webinars Cloud",
		ASNs:        []int{39351},
		Subnets: []string{
			"170.114.0.0/16", "69.174.248.0/21", "69.174.252.0/22", "144.195.0.0/16",
			"3.7.35.0/25", "3.235.71.128/25",
		},
		Ports:   []string{"tcp:443", "tcp:8801-8802", "udp:3478-3479", "udp:8801-8810"},
		Enabled: true,
	},
	{
		ID:          "teams",
		Name:        "Microsoft Teams",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Microsoft Teams, Skype for Business and Office365 Media",
		ASNs:        []int{8075},
		Subnets: []string{
			"52.112.0.0/14", "52.120.0.0/14", "13.107.64.0/18",
		},
		Ports:   []string{"tcp:443", "udp:3478-3481"},
		Enabled: true,
	},
	{
		ID:          "chatgpt",
		Name:        "ChatGPT / OpenAI",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "OpenAI ChatGPT and API Endpoints",
		ASNs:        []int{398324},
		Subnets: []string{
			"24.199.123.0/24", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "anydesk",
		Name:        "AnyDesk",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "AnyDesk Remote Desktop Control and Relay Servers",
		ASNs:        []int{206499},
		Subnets: []string{
			"185.152.64.0/22",
		},
		Ports:   []string{"tcp:7070", "tcp:443", "tcp:80"},
		Enabled: true,
	},
	{
		ID:          "teamviewer",
		Name:        "TeamViewer",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "TeamViewer Remote Access and Coordination Routers",
		ASNs:        []int{41793},
		Subnets: []string{
			"185.188.32.0/22",
		},
		Ports:   []string{"tcp:5938", "tcp:443", "tcp:80"},
		Enabled: true,
	},
	{
		ID:          "tor",
		Name:        "Tor Network",
		Group:       "remote_access",
		Category:    "Anonymizers & Proxies",
		Description: "Tor Anonymity Network Directory Authorities and Exit Relays",
		Subnets: []string{
			"86.59.21.38/32", "128.31.0.39/32", "131.188.40.189/32", "193.23.244.244/32",
			"194.109.206.212/32", "204.13.164.118/32", "199.58.81.140/32",
		},
		Ports:   []string{"tcp:9001", "tcp:9030", "tcp:9050", "tcp:9051"},
		Enabled: true,
	},
}

// Built-in Application Groups
var BuiltinApplicationGroups = []ApplicationGroup{
	{
		ID:          "group:messaging",
		Name:        "Messaging & VoIP",
		Description: "All communication platforms (Telegram, WhatsApp, Discord, Zoom, Teams)",
		AppIDs:      []string{"telegram", "whatsapp", "discord", "zoom", "teams"},
	},
	{
		ID:          "group:social_media",
		Name:        "Social Media",
		Description: "Social networks (TikTok, Meta, Telegram, Discord)",
		AppIDs:      []string{"tiktok", "meta", "telegram", "discord"},
	},
	{
		ID:          "group:streaming",
		Name:        "Media Streaming",
		Description: "Video and music streaming (Netflix, YouTube, Spotify)",
		AppIDs:      []string{"netflix", "youtube", "spotify"},
	},
	{
		ID:          "group:gaming",
		Name:        "Gaming & Game Launchers",
		Description: "Game distribution platforms and servers (Steam)",
		AppIDs:      []string{"steam"},
	},
	{
		ID:          "group:p2p",
		Name:        "P2P & File Sharing",
		Description: "Peer-to-peer file sharing and torrent protocols (BitTorrent)",
		AppIDs:      []string{"bittorrent"},
	},
	{
		ID:          "group:remote_access",
		Name:        "Remote Access & Anonymizers",
		Description: "Remote administration tools and proxies (AnyDesk, TeamViewer, Tor)",
		AppIDs:      []string{"anydesk", "teamviewer", "tor"},
	},
	{
		ID:          "group:ai",
		Name:        "AI & Productivity",
		Description: "Generative AI and assistant APIs (ChatGPT / OpenAI)",
		AppIDs:      []string{"chatgpt"},
	},
}

// NormalizeAppIdentifier normalizes single or comma-separated application/group identifiers into a canonical sorted comma-separated string
func NormalizeAppIdentifier(identifier string) string {
	identifier = strings.TrimPrefix(identifier, "!")
	parts := strings.FieldsFunc(identifier, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(parts) == 0 {
		return ""
	}
	var cleaned []string
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "!")
		p = strings.TrimPrefix(p, "app:")
		p = strings.TrimPrefix(p, "app_")
		if p != "" && !seen[p] {
			seen[p] = true
			cleaned = append(cleaned, p)
		}
	}
	sort.Strings(cleaned)
	return strings.Join(cleaned, ",")
}

// GetAppIPSetName generates a consistent Linux IPSet name for an application, group, or combination
func GetAppIPSetName(identifier string) string {
	norm := NormalizeAppIdentifier(identifier)
	if norm == "" {
		return "dt_ap_none"
	}
	return "dt_ap_" + listToken(norm)
}

// ApplicationManager handles persistence and ipset synchronization for application control
type ApplicationManager struct {
	mu           sync.RWMutex
	applications []Application
	groups       []ApplicationGroup
}

var (
	appMgrInstance *ApplicationManager
	appMgrOnce     sync.Once
)

func GetApplicationManager() *ApplicationManager {
	appMgrOnce.Do(func() {
		appMgrInstance = &ApplicationManager{
			applications: make([]Application, len(BuiltinApplications)),
			groups:       make([]ApplicationGroup, len(BuiltinApplicationGroups)),
		}
		copy(appMgrInstance.applications, BuiltinApplications)
		copy(appMgrInstance.groups, BuiltinApplicationGroups)
		appMgrInstance.load()
	})
	return appMgrInstance
}

func (m *ApplicationManager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(ApplicationsConfigFile)
	if err != nil {
		return
	}

	var stored ApplicationsData
	if err := json.Unmarshal(data, &stored); err == nil {
		if len(stored.Applications) > 0 {
			// Merge custom apps with built-in
			customMap := make(map[string]Application)
			for _, app := range stored.Applications {
				if app.Custom {
					customMap[app.ID] = app
				}
			}
			for _, customApp := range customMap {
				m.applications = append(m.applications, customApp)
			}
		}
		if len(stored.Groups) > 0 {
			for _, grp := range stored.Groups {
				if grp.Custom {
					m.groups = append(m.groups, grp)
				}
			}
		}
	}
}

func (m *ApplicationManager) saveLocked() error {
	_ = os.MkdirAll(filepath.Dir(ApplicationsConfigFile), 0755)
	data := ApplicationsData{
		Applications: m.applications,
		Groups:       m.groups,
	}
	bytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ApplicationsConfigFile, bytes, 0644)
}

func (m *ApplicationManager) ListApplications() []Application {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Application, len(m.applications))
	copy(res, m.applications)
	return res
}

func (m *ApplicationManager) ListGroups() []ApplicationGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]ApplicationGroup, len(m.groups))
	copy(res, m.groups)
	return res
}

func (m *ApplicationManager) SaveApplication(app Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if app.ID == "" {
		app.ID = strings.ToLower(strings.ReplaceAll(app.Name, " ", "-"))
	}
	app.Custom = true

	found := false
	for i, existing := range m.applications {
		if existing.ID == app.ID {
			m.applications[i] = app
			found = true
			break
		}
	}
	if !found {
		m.applications = append(m.applications, app)
	}

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) DeleteApplication(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	newApps := make([]Application, 0, len(m.applications))
	for _, app := range m.applications {
		if app.ID != id || !app.Custom {
			newApps = append(newApps, app)
		}
	}
	m.applications = newApps

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) SaveGroup(grp ApplicationGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if grp.ID == "" {
		grp.ID = "group:" + strings.ToLower(strings.ReplaceAll(grp.Name, " ", "-"))
	}
	if !strings.HasPrefix(grp.ID, "group:") {
		grp.ID = "group:" + grp.ID
	}
	grp.Custom = true

	found := false
	for i, existing := range m.groups {
		if existing.ID == grp.ID {
			m.groups[i] = grp
			found = true
			break
		}
	}
	if !found {
		m.groups = append(m.groups, grp)
	}

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) DeleteGroup(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	newGrps := make([]ApplicationGroup, 0, len(m.groups))
	for _, grp := range m.groups {
		if grp.ID != id || !grp.Custom {
			newGrps = append(newGrps, grp)
		}
	}
	m.groups = newGrps

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

// resolveSubnetsLocked gathers all CIDR subnets for a given application ID, group ID, or comma-separated list
func (m *ApplicationManager) resolveSubnetsLocked(id string) []string {
	cleanID := strings.TrimPrefix(id, "!")
	items := strings.FieldsFunc(cleanID, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(items) == 0 {
		return nil
	}

	var combined []string
	seen := make(map[string]bool)

	for _, rawItem := range items {
		item := strings.TrimSpace(rawItem)
		item = strings.TrimPrefix(item, "!")
		item = strings.TrimPrefix(item, "app:")
		item = strings.TrimPrefix(item, "app_")
		if item == "" {
			continue
		}

		// Check if identifier is an Application Group
		if strings.HasPrefix(item, "group:") {
			for _, grp := range m.groups {
				if grp.ID == item || "group:"+grp.Name == item || grp.Name == strings.TrimPrefix(item, "group:") {
					for _, appID := range grp.AppIDs {
						for _, app := range m.applications {
							if app.ID == appID || app.Name == appID {
								for _, sub := range app.Subnets {
									if !seen[sub] {
										seen[sub] = true
										combined = append(combined, sub)
									}
								}
							}
						}
					}
				}
			}
			continue
		}

		// Single Application
		for _, app := range m.applications {
			if app.ID == item || strings.ToLower(app.Name) == strings.ToLower(item) {
				for _, sub := range app.Subnets {
					if !seen[sub] {
						seen[sub] = true
						combined = append(combined, sub)
					}
				}
			}
		}
	}

	return combined
}

// ResolveSubnetsForIdentifier gathers all CIDR subnets for a given application ID or group ID
func (m *ApplicationManager) ResolveSubnetsForIdentifier(id string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.resolveSubnetsLocked(id)
}

// SyncIPSets ensures kernel ipset structures exist for all defined applications and groups
func (m *ApplicationManager) SyncIPSets(referencedAppStrings ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncIPSetsLocked(referencedAppStrings...)
}

func (m *ApplicationManager) syncIPSetsLocked(referencedAppStrings ...string) error {
	// 1. Sync individual applications
	for _, app := range m.applications {
		setName := GetAppIPSetName(app.ID)
		if len(app.Subnets) == 0 {
			continue
		}
		if err := replaceSet(setName, "inet", app.Subnets); err != nil {
			// Best effort logging if ipset command fails
			_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
			for _, sub := range app.Subnets {
				_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
			}
		}
	}

	// 2. Sync application groups
	for _, grp := range m.groups {
		setName := GetAppIPSetName(grp.ID)
		var combined []string
		seen := make(map[string]bool)
		for _, appID := range grp.AppIDs {
			for _, app := range m.applications {
				if app.ID == appID {
					for _, sub := range app.Subnets {
						if !seen[sub] {
							seen[sub] = true
							combined = append(combined, sub)
						}
					}
				}
			}
		}
		if len(combined) > 0 {
			if err := replaceSet(setName, "inet", combined); err != nil {
				_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
				for _, sub := range combined {
					_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
				}
			}
		}
	}

	// 3. Sync referenced multi-app or composite rule sets
	for _, ref := range referencedAppStrings {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		setName := GetAppIPSetName(ref)
		subnets := m.resolveSubnetsLocked(ref)
		if len(subnets) > 0 {
			if err := replaceSet(setName, "inet", subnets); err != nil {
				_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
				for _, sub := range subnets {
					_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
				}
			}
		}
	}

	return nil
}

// ValidateApplicationIdentifier verifies if an app or group exists
func (m *ApplicationManager) ValidateApplicationIdentifier(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cleanID := strings.TrimPrefix(id, "!")
	items := strings.FieldsFunc(cleanID, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(items) == 0 {
		return false
	}

	for _, rawItem := range items {
		item := strings.TrimSpace(rawItem)
		item = strings.TrimPrefix(item, "!")
		item = strings.TrimPrefix(item, "app:")
		item = strings.TrimPrefix(item, "app_")
		if item == "" {
			continue
		}
		found := false
		for _, app := range m.applications {
			if app.ID == item || strings.ToLower(app.Name) == strings.ToLower(item) {
				found = true
				break
			}
		}
		if !found {
			for _, grp := range m.groups {
				if grp.ID == item || "group:"+grp.Name == item || grp.Name == strings.TrimPrefix(item, "group:") {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}
