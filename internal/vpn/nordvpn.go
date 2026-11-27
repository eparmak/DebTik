package vpn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

const (
	NordVPNStorePath = "/etc/debtik/vpn/nordvpn.json"
	NordVPNCachePath = "/etc/debtik/vpn/nordvpn_cache.json"
	nordVPNAPIBase   = "https://api.nordvpn.com/v1"
)

// NordVPNAccount stores a NordVPN account's access token and derived NordLynx/service credentials.
type NordVPNAccount struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	AccessToken     string `json:"access_token,omitempty"`
	PrivateKey      string `json:"private_key,omitempty"`
	PublicKey       string `json:"public_key,omitempty"`
	ServiceUsername string `json:"service_username,omitempty"`
	ServicePassword string `json:"service_password,omitempty"`
	Status          string `json:"status,omitempty"` // "synced", "manual", "error"
	LastSyncedAt    string `json:"last_synced_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	Comment         string `json:"comment,omitempty"`
}

// NordVPNTunnel represents a configured NordVPN (NordLynx/WireGuard) tunnel instance.
type NordVPNTunnel struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"` // Linux interface name, e.g. nvpn-de
	AccountID           string   `json:"account_id,omitempty"`
	PrivateKey          string   `json:"private_key,omitempty"` // Optional override if no AccountID
	SelectionMode       string   `json:"selection_mode"`        // "auto" or "manual"
	Country             string   `json:"country"`               // e.g. "DE", "Germany"
	CountryID           int      `json:"country_id,omitempty"`
	City                string   `json:"city,omitempty"`
	Group               string   `json:"group,omitempty"` // "standard", "p2p", "double_vpn", "onion_over_vpn", "dedicated_ip"
	ServerHostname      string   `json:"server_hostname,omitempty"`
	ServerIP            string   `json:"server_ip,omitempty"`
	ServerPublicKey     string   `json:"server_public_key,omitempty"`
	ServerLoad          int      `json:"server_load,omitempty"`
	EndpointPort        int      `json:"endpoint_port"` // default 51820
	LocalIP             string   `json:"local_ip"`      // default 10.5.0.2/32
	MTU                 int      `json:"mtu"`           // default 1420
	PersistentKeepalive int      `json:"persistent_keepalive"`
	RoutingMode         string   `json:"routing_mode"` // "policy", "default", "table_only"
	TableID             int      `json:"table_id"`     // e.g. 210
	SourceSubnets       []string `json:"source_subnets,omitempty"`
	BypassSubnets       []string `json:"bypass_subnets,omitempty"`
	FirewallMark        int      `json:"firewall_mark,omitempty"`
	AutoNAT             bool     `json:"auto_nat"`
	MSSClamp            bool     `json:"mss_clamp"`
	KillSwitch          bool     `json:"kill_switch"`
	UseNordDNS          bool     `json:"use_nord_dns"`
	CustomDNS           string   `json:"custom_dns,omitempty"`
	AutoFailover        bool     `json:"auto_failover"`
	FailoverMaxLoad     int      `json:"failover_max_load,omitempty"`
	Disabled            bool     `json:"disabled"`
	Comment             string   `json:"comment,omitempty"`

	// Live telemetry (runtime only)
	Running       bool   `json:"running"`
	Connected     bool   `json:"connected"`
	Uptime        string `json:"uptime,omitempty"`
	LastHandshake string `json:"last_handshake,omitempty"`
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	PublicExitIP  string `json:"public_exit_ip,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	LastRotatedAt string `json:"last_rotated_at,omitempty"`
}

// NordVPNCountry represents a country available in NordVPN.
type NordVPNCountry struct {
	ID   int           `json:"id"`
	Name string        `json:"name"`
	Code string        `json:"code"`
	Cities []NordVPNCity `json:"cities,omitempty"`
}

// NordVPNCity represents a city inside a NordVPN country.
type NordVPNCity struct {
	ID        int     `json:"id"`
	Name      string  `json:"name"`
	Latitude  float64 `json:"latitude,omitempty"`
	Longitude float64 `json:"longitude,omitempty"`
	HubScore  int     `json:"hub_score,omitempty"`
}

// NordVPNServer represents a NordVPN NordLynx server.
type NordVPNServer struct {
	ID        int      `json:"id"`
	Name      string   `json:"name"`
	Hostname  string   `json:"hostname"`
	Station   string   `json:"station"`
	Load      int      `json:"load"`
	Status    string   `json:"status"`
	Country   string   `json:"country"`
	CountryCode string `json:"country_code"`
	City      string   `json:"city"`
	PublicKey string   `json:"public_key"`
	Groups    []string `json:"groups,omitempty"`
}

type nordVPNStoreData struct {
	Accounts []NordVPNAccount `json:"accounts"`
	Tunnels  []NordVPNTunnel  `json:"tunnels"`
}

type nordVPNCacheData struct {
	Countries []NordVPNCountry `json:"countries"`
	Servers   []NordVPNServer  `json:"servers"`
	UpdatedAt string           `json:"updated_at"`
}

type NordVPNManager struct {
	mu         sync.Mutex
	storePath  string
	cachePath  string
	accounts   []NordVPNAccount
	tunnels    []NordVPNTunnel
	countries  []NordVPNCountry
	servers    []NordVPNServer
	cacheTime  string
	startedAt  map[string]time.Time
	httpClient *http.Client
}

func NewNordVPNManager() *NordVPNManager {
	return newNordVPNManagerWithPaths(NordVPNStorePath, NordVPNCachePath)
}

func newNordVPNManagerWithPaths(storePath, cachePath string) *NordVPNManager {
	m := &NordVPNManager{
		storePath: storePath,
		cachePath: cachePath,
		accounts:  make([]NordVPNAccount, 0),
		tunnels:   make([]NordVPNTunnel, 0),
		countries: make([]NordVPNCountry, 0),
		servers:   make([]NordVPNServer, 0),
		startedAt: make(map[string]time.Time),
		httpClient: &http.Client{
			Timeout: 12 * time.Second,
		},
	}
	m.load()
	m.loadCache()

	// Autostart enabled tunnels if running on production store path
	if storePath == NordVPNStorePath {
		for _, t := range m.tunnels {
			if !t.Disabled {
				name := t.Name
				go func(n string) {
					if err := m.StartTunnel(n); err != nil {
						log.Printf("[NordVPN] Autostart %s failed: %v", n, err)
					}
				}(name)
			}
		}
		go m.startHealthMonitor()
	}

	return m
}

func (m *NordVPNManager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.storePath)
	if err != nil {
		return
	}
	var store nordVPNStoreData
	if err := json.Unmarshal(data, &store); err == nil {
		if store.Accounts != nil {
			m.accounts = store.Accounts
		}
		if store.Tunnels != nil {
			m.tunnels = store.Tunnels
		}
	}
}

func (m *NordVPNManager) saveLocked() error {
	dir := filepath.Dir(m.storePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	store := nordVPNStoreData{
		Accounts: m.accounts,
		Tunnels:  m.tunnels,
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.storePath, data, 0600)
}

func (m *NordVPNManager) loadCache() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.cachePath)
	if err != nil {
		return
	}
	var cache nordVPNCacheData
	if err := json.Unmarshal(data, &cache); err == nil {
		if cache.Countries != nil {
			m.countries = cache.Countries
		}
		if cache.Servers != nil {
			m.servers = cache.Servers
		}
		m.cacheTime = cache.UpdatedAt
	}
}

func (m *NordVPNManager) saveCacheLocked() error {
	dir := filepath.Dir(m.cachePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	cache := nordVPNCacheData{
		Countries: m.countries,
		Servers:   m.servers,
		UpdatedAt: m.cacheTime,
	}
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.cachePath, data, 0644)
}

func genID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%x-%d", prefix, b, time.Now().Unix()%10000)
}

// ---------------- Account Management ----------------

func (m *NordVPNManager) ListAccounts() []NordVPNAccount {
	m.mu.Lock()
	defer m.mu.Unlock()

	res := make([]NordVPNAccount, len(m.accounts))
	copy(res, m.accounts)
	return res
}

func (m *NordVPNManager) SaveAccount(acc NordVPNAccount) (*NordVPNAccount, error) {
	acc.Name = strings.TrimSpace(acc.Name)
	if acc.Name == "" {
		return nil, errors.New("account name is required")
	}
	acc.AccessToken = strings.TrimSpace(acc.AccessToken)
	acc.PrivateKey = strings.TrimSpace(acc.PrivateKey)

	if acc.PrivateKey != "" {
		rawKey, decErr := base64.StdEncoding.DecodeString(acc.PrivateKey)
		if decErr != nil || len(rawKey) != 32 {
			return nil, errors.New("invalid WireGuard/NordLynx private key: must be a 44-character base64 key (from wg show nordlynx private-key)")
		}
		if acc.PublicKey == "" {
			if pub, err := deriveWGPublicKey(acc.PrivateKey); err == nil {
				acc.PublicKey = pub
			}
		}
	}
	if acc.Status == "" {
		if acc.PrivateKey != "" {
			acc.Status = "manual"
		} else {
			acc.Status = "pending"
		}
	}

	m.mu.Lock()
	if acc.ID == "" {
		acc.ID = genID("nvpn-acc")
	}
	found := false
	for i := range m.accounts {
		if m.accounts[i].ID == acc.ID || strings.EqualFold(m.accounts[i].Name, acc.Name) {
			if acc.AccessToken == "" {
				acc.AccessToken = m.accounts[i].AccessToken
			}
			if acc.PrivateKey == "" {
				acc.PrivateKey = m.accounts[i].PrivateKey
				acc.PublicKey = m.accounts[i].PublicKey
			}
			acc.ID = m.accounts[i].ID
			m.accounts[i] = acc
			found = true
			break
		}
	}
	if !found {
		m.accounts = append(m.accounts, acc)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}

	// Auto-sync credentials if access token is provided and no private key is set yet
	if acc.AccessToken != "" && acc.PrivateKey == "" {
		synced, syncErr := m.SyncAccountCredentials(acc.ID)
		if syncErr == nil {
			return synced, nil
		}
	}

	return &acc, nil
}

func (m *NordVPNManager) DeleteAccount(idOrName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	idx := -1
	for i, a := range m.accounts {
		if a.ID == idOrName || strings.EqualFold(a.Name, idOrName) {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("account not found: %s", idOrName)
	}
	m.accounts = append(m.accounts[:idx], m.accounts[idx+1:]...)
	return m.saveLocked()
}

// SyncAccountCredentials fetches the NordLynx private key and service credentials from NordVPN API.
func (m *NordVPNManager) SyncAccountCredentials(idOrName string) (*NordVPNAccount, error) {
	m.mu.Lock()
	var target *NordVPNAccount
	targetIdx := -1
	for i := range m.accounts {
		if m.accounts[i].ID == idOrName || strings.EqualFold(m.accounts[i].Name, idOrName) {
			cp := m.accounts[i]
			target = &cp
			targetIdx = i
			break
		}
	}
	m.mu.Unlock()

	if target == nil {
		return nil, fmt.Errorf("account not found: %s", idOrName)
	}
	if target.AccessToken == "" {
		return nil, errors.New("access token is required to sync credentials from NordVPN API")
	}

	req, err := http.NewRequest("GET", nordVPNAPIBase+"/users/services/credentials", nil)
	if err != nil {
		return nil, err
	}
	authStr := base64.StdEncoding.EncodeToString([]byte("token:" + target.AccessToken))
	req.Header.Set("Authorization", "Basic "+authStr)
	req.Header.Set("User-Agent", "DebTik-Router/2.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		m.updateAccountError(target.ID, err.Error())
		return nil, fmt.Errorf("NordVPN API request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		errMsg := fmt.Sprintf("API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		m.updateAccountError(target.ID, errMsg)
		return nil, errors.New(errMsg)
	}

	var creds struct {
		Username           string `json:"username"`
		Password           string `json:"password"`
		NordlynxPrivateKey string `json:"nordlynx_private_key"`
	}
	if err := json.Unmarshal(body, &creds); err != nil {
		m.updateAccountError(target.ID, err.Error())
		return nil, fmt.Errorf("invalid API response: %w", err)
	}
	if creds.NordlynxPrivateKey == "" {
		errMsg := "NordVPN API did not return a nordlynx_private_key"
		m.updateAccountError(target.ID, errMsg)
		return nil, errors.New(errMsg)
	}

	pubKey, _ := deriveWGPublicKey(creds.NordlynxPrivateKey)

	m.mu.Lock()
	defer m.mu.Unlock()
	if targetIdx >= 0 && targetIdx < len(m.accounts) && m.accounts[targetIdx].ID == target.ID {
		m.accounts[targetIdx].PrivateKey = creds.NordlynxPrivateKey
		m.accounts[targetIdx].PublicKey = pubKey
		m.accounts[targetIdx].ServiceUsername = creds.Username
		m.accounts[targetIdx].ServicePassword = creds.Password
		m.accounts[targetIdx].Status = "synced"
		m.accounts[targetIdx].LastSyncedAt = time.Now().Format(time.RFC3339)
		m.accounts[targetIdx].LastError = ""
		_ = m.saveLocked()
		res := m.accounts[targetIdx]
		return &res, nil
	}
	return nil, errors.New("account removed during sync")
}

func (m *NordVPNManager) updateAccountError(id, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.accounts {
		if m.accounts[i].ID == id {
			m.accounts[i].Status = "error"
			m.accounts[i].LastError = errMsg
			_ = m.saveLocked()
			break
		}
	}
}

func deriveWGPublicKey(privKey string) (string, error) {
	if _, err := exec.LookPath("wg"); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "wg", "pubkey")
	cmd.Stdin = strings.NewReader(strings.TrimSpace(privKey) + "\n")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ---------------- Server Discovery & API ----------------

type nordAPIServerRaw struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Station  string `json:"station"`
	Load     int    `json:"load"`
	Status   string `json:"status"`
	Locations []struct {
		Country struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			Code string `json:"code"`
			City struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Groups []struct {
		Identifier string `json:"identifier"`
		Title      string `json:"title"`
	} `json:"groups"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Metadata   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"metadata"`
	} `json:"technologies"`
}

func parseNordAPIServer(raw nordAPIServerRaw) (NordVPNServer, bool) {
	var pubKey string
	for _, tech := range raw.Technologies {
		if tech.Identifier == "wireguard_udp" {
			for _, meta := range tech.Metadata {
				if meta.Name == "public_key" {
					pubKey = meta.Value
					break
				}
			}
		}
	}
	if pubKey == "" || raw.Station == "" {
		return NordVPNServer{}, false
	}
	srv := NordVPNServer{
		ID:        raw.ID,
		Name:      raw.Name,
		Hostname:  raw.Hostname,
		Station:   raw.Station,
		Load:      raw.Load,
		Status:    raw.Status,
		PublicKey: pubKey,
	}
	if len(raw.Locations) > 0 {
		srv.Country = raw.Locations[0].Country.Name
		srv.CountryCode = raw.Locations[0].Country.Code
		srv.City = raw.Locations[0].Country.City.Name
	}
	for _, g := range raw.Groups {
		srv.Groups = append(srv.Groups, g.Identifier)
	}
	return srv, true
}

func (m *NordVPNManager) ListCountries(refresh bool) ([]NordVPNCountry, error) {
	m.mu.Lock()
	cached := make([]NordVPNCountry, len(m.countries))
	copy(cached, m.countries)
	m.mu.Unlock()

	if len(cached) > 0 && !refresh {
		return cached, nil
	}

	req, err := http.NewRequest("GET", nordVPNAPIBase+"/servers/countries", nil)
	if err != nil {
		return cached, err
	}
	req.Header.Set("User-Agent", "DebTik-Router/2.0")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		if len(cached) > 0 {
			return cached, nil
		}
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode != http.StatusOK {
		if len(cached) > 0 {
			return cached, nil
		}
		return nil, fmt.Errorf("countries API HTTP %d", resp.StatusCode)
	}

	var countries []NordVPNCountry
	if err := json.Unmarshal(body, &countries); err != nil {
		return cached, err
	}
	sort.Slice(countries, func(i, j int) bool {
		return countries[i].Name < countries[j].Name
	})

	m.mu.Lock()
	m.countries = countries
	m.cacheTime = time.Now().Format(time.RFC3339)
	_ = m.saveCacheLocked()
	m.mu.Unlock()

	return countries, nil
}

// FetchServers queries NordVPN recommendations or server list filtered by country, group, and limit.
func (m *NordVPNManager) FetchServers(country string, group string, limit int, refresh bool) ([]NordVPNServer, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}

	m.mu.Lock()
	cachedServers := make([]NordVPNServer, len(m.servers))
	copy(cachedServers, m.servers)
	m.mu.Unlock()

	if !refresh && len(cachedServers) > 0 && country == "" && group == "" {
		if len(cachedServers) > limit {
			return cachedServers[:limit], nil
		}
		return cachedServers, nil
	}

	// Build recommendations query with wireguard_udp filter
	params := url.Values{}
	params.Set("filters[servers_technologies][identifier]", "wireguard_udp")
	params.Set("limit", strconv.Itoa(limit))

	if country != "" {
		countryID := m.resolveCountryID(country)
		if countryID > 0 {
			params.Set("filters[country_id]", strconv.Itoa(countryID))
		}
	}
	if group != "" && group != "all" {
		groupIdent := mapGroupIdentifier(group)
		if groupIdent != "" {
			params.Set("filters[servers_groups][identifier]", groupIdent)
		}
	}

	apiURL := nordVPNAPIBase + "/servers/recommendations?" + params.Encode()
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DebTik-Router/2.0")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return m.filterCachedServers(cachedServers, country, group, limit), err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode != http.StatusOK {
		return m.filterCachedServers(cachedServers, country, group, limit), fmt.Errorf("servers API HTTP %d", resp.StatusCode)
	}

	var rawList []nordAPIServerRaw
	if err := json.Unmarshal(body, &rawList); err != nil {
		return nil, err
	}

	var result []NordVPNServer
	for _, raw := range rawList {
		if srv, ok := parseNordAPIServer(raw); ok {
			result = append(result, srv)
		}
	}

	if country == "" && group == "" && len(result) > 0 {
		m.mu.Lock()
		m.servers = result
		m.cacheTime = time.Now().Format(time.RFC3339)
		_ = m.saveCacheLocked()
		m.mu.Unlock()
	}

	return result, nil
}

func (m *NordVPNManager) filterCachedServers(servers []NordVPNServer, country, group string, limit int) []NordVPNServer {
	var out []NordVPNServer
	for _, s := range servers {
		if country != "" && !strings.EqualFold(s.CountryCode, country) && !strings.EqualFold(s.Country, country) {
			continue
		}
		if group != "" && group != "all" {
			matched := false
			ident := mapGroupIdentifier(group)
			for _, g := range s.Groups {
				if g == ident {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (m *NordVPNManager) resolveCountryID(country string) int {
	country = strings.TrimSpace(country)
	if country == "" {
		return 0
	}
	if id, err := strconv.Atoi(country); err == nil && id > 0 {
		return id
	}
	countries, err := m.ListCountries(false)
	if err != nil {
		return 0
	}
	for _, c := range countries {
		if strings.EqualFold(c.Code, country) || strings.EqualFold(c.Name, country) {
			return c.ID
		}
	}
	return 0
}

func mapGroupIdentifier(group string) string {
	switch strings.ToLower(strings.TrimSpace(group)) {
	case "standard", "legacy_standard":
		return "legacy_standard"
	case "p2p", "legacy_p2p":
		return "legacy_p2p"
	case "double_vpn", "legacy_double_vpn":
		return "legacy_double_vpn"
	case "onion", "onion_over_vpn", "legacy_onion_over_vpn":
		return "legacy_onion_over_vpn"
	case "obfuscated", "legacy_obfuscated_servers":
		return "legacy_obfuscated_servers"
	case "dedicated_ip", "legacy_dedicated_ip":
		return "legacy_dedicated_ip"
	default:
		return group
	}
}

// ---------------- Tunnel CRUD & Runtime ----------------

func (m *NordVPNManager) ListTunnels() []NordVPNTunnel {
	m.mu.Lock()
	res := make([]NordVPNTunnel, len(m.tunnels))
	copy(res, m.tunnels)
	startedCopy := make(map[string]time.Time, len(m.startedAt))
	for k, v := range m.startedAt {
		startedCopy[k] = v
	}
	m.mu.Unlock()

	for i := range res {
		t := &res[i]
		if link, err := netlink.LinkByName(t.Name); err == nil {
			t.Running = (link.Attrs().Flags & net.FlagUp) != 0
			m.populateWGTelemetry(t)
			if st, ok := startedCopy[t.Name]; ok && t.Running {
				t.Uptime = time.Since(st).Round(time.Second).String()
			}
		} else {
			t.Running = false
			t.Connected = false
		}
	}
	return res
}

func (m *NordVPNManager) populateWGTelemetry(t *NordVPNTunnel) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "wg", "show", t.Name, "dump").Output()
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for idx, line := range lines {
		if idx == 0 {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) >= 8 {
			hsSec, _ := strconv.ParseInt(cols[4], 10, 64)
			rx, _ := strconv.ParseInt(cols[5], 10, 64)
			tx, _ := strconv.ParseInt(cols[6], 10, 64)
			t.RxBytes = rx
			t.TxBytes = tx
			if hsSec > 0 {
				hsTime := time.Unix(hsSec, 0)
				ago := time.Since(hsTime).Round(time.Second)
				t.LastHandshake = ago.String() + " ago"
				t.Connected = ago < 3*time.Minute
			}
		}
	}
}

func (m *NordVPNManager) SaveTunnel(t NordVPNTunnel) (*NordVPNTunnel, error) {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return nil, errors.New("tunnel interface name is required")
	}
	if len(t.Name) > 15 {
		return nil, errors.New("interface name must be 15 characters or less")
	}
	if t.SelectionMode == "" {
		t.SelectionMode = "auto"
	}
	if t.EndpointPort <= 0 {
		t.EndpointPort = 51820
	}
	if t.LocalIP == "" {
		t.LocalIP = "10.5.0.2/32"
	}
	if t.MTU <= 0 {
		t.MTU = 1420
	}
	if t.PersistentKeepalive <= 0 {
		t.PersistentKeepalive = 25
	}
	if t.RoutingMode == "" {
		t.RoutingMode = "policy"
	}
	if t.Group == "" {
		t.Group = "standard"
	}

	m.mu.Lock()
	if t.ID == "" {
		t.ID = genID("nvpn-tun")
	}
	if t.TableID <= 0 {
		t.TableID = m.nextTableIDLocked()
	}

	found := false
	for i := range m.tunnels {
		if m.tunnels[i].ID == t.ID || strings.EqualFold(m.tunnels[i].Name, t.Name) {
			t.ID = m.tunnels[i].ID
			if t.PrivateKey == "" {
				t.PrivateKey = m.tunnels[i].PrivateKey
			}
			// Preserve server details if not explicitly overwritten
			if t.SelectionMode == "auto" && t.ServerIP == "" {
				t.ServerIP = m.tunnels[i].ServerIP
				t.ServerHostname = m.tunnels[i].ServerHostname
				t.ServerPublicKey = m.tunnels[i].ServerPublicKey
				t.ServerLoad = m.tunnels[i].ServerLoad
			}
			m.tunnels[i] = t
			found = true
			break
		}
	}
	if !found {
		m.tunnels = append(m.tunnels, t)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if m.storePath == NordVPNStorePath {
		if t.Disabled {
			_ = m.StopTunnel(t.Name)
		} else {
			_ = m.StartTunnel(t.Name)
		}
	}
	return &t, nil
}

func (m *NordVPNManager) nextTableIDLocked() int {
	used := make(map[int]bool)
	for _, t := range m.tunnels {
		if t.TableID > 0 {
			used[t.TableID] = true
		}
	}
	for id := 210; id < 250; id++ {
		if !used[id] {
			return id
		}
	}
	return 210
}

func (m *NordVPNManager) DeleteTunnel(idOrName string) error {
	m.mu.Lock()
	idx := -1
	var name string
	for i, t := range m.tunnels {
		if t.ID == idOrName || strings.EqualFold(t.Name, idOrName) {
			idx = i
			name = t.Name
			break
		}
	}
	if idx == -1 {
		m.mu.Unlock()
		return fmt.Errorf("tunnel not found: %s", idOrName)
	}
	m.tunnels = append(m.tunnels[:idx], m.tunnels[idx+1:]...)
	err := m.saveLocked()
	m.mu.Unlock()

	if m.storePath == NordVPNStorePath && name != "" {
		_ = m.StopTunnel(name)
	}
	return err
}

func (m *NordVPNManager) SetTunnelState(idOrName string, disabled bool) error {
	m.mu.Lock()
	var name string
	for i := range m.tunnels {
		if m.tunnels[i].ID == idOrName || strings.EqualFold(m.tunnels[i].Name, idOrName) {
			m.tunnels[i].Disabled = disabled
			name = m.tunnels[i].Name
			break
		}
	}
	if name == "" {
		m.mu.Unlock()
		return fmt.Errorf("tunnel not found: %s", idOrName)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}

	if m.storePath == NordVPNStorePath {
		if disabled {
			return m.StopTunnel(name)
		}
		return m.StartTunnel(name)
	}
	return nil
}

func (m *NordVPNManager) resolvePrivateKey(t *NordVPNTunnel) (string, error) {
	if strings.TrimSpace(t.PrivateKey) != "" {
		return strings.TrimSpace(t.PrivateKey), nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.accounts {
		if (t.AccountID != "" && a.ID == t.AccountID) || (t.AccountID == "" && a.PrivateKey != "") {
			if a.PrivateKey != "" {
				return a.PrivateKey, nil
			}
		}
	}
	return "", errors.New("no NordLynx private key available (configure an Account and sync credentials, or provide a Private Key)")
}

func (m *NordVPNManager) StartTunnel(idOrName string) error {
	m.mu.Lock()
	var tun *NordVPNTunnel
	tunIdx := -1
	for i := range m.tunnels {
		if m.tunnels[i].ID == idOrName || strings.EqualFold(m.tunnels[i].Name, idOrName) {
			cp := m.tunnels[i]
			tun = &cp
			tunIdx = i
			break
		}
	}
	m.mu.Unlock()

	if tun == nil {
		return fmt.Errorf("tunnel not found: %s", idOrName)
	}

	privKey, err := m.resolvePrivateKey(tun)
	if err != nil {
		m.setTunnelError(tun.ID, err.Error())
		return err
	}

	// Select server if auto mode or missing server details
	if tun.SelectionMode == "auto" || tun.ServerIP == "" || tun.ServerPublicKey == "" {
		servers, err := m.FetchServers(tun.Country, tun.Group, 10, true)
		if err != nil || len(servers) == 0 {
			if tun.ServerIP == "" || tun.ServerPublicKey == "" {
				errMsg := fmt.Sprintf("failed to find NordVPN server: %v", err)
				m.setTunnelError(tun.ID, errMsg)
				return errors.New(errMsg)
			}
		} else {
			chosen := servers[0]
			if tun.City != "" {
				for _, s := range servers {
					if strings.EqualFold(s.City, tun.City) {
						chosen = s
						break
					}
				}
			}
			tun.ServerHostname = chosen.Hostname
			tun.ServerIP = chosen.Station
			tun.ServerPublicKey = chosen.PublicKey
			tun.ServerLoad = chosen.Load
			tun.LastRotatedAt = time.Now().Format(time.RFC3339)

			m.mu.Lock()
			if tunIdx < len(m.tunnels) && m.tunnels[tunIdx].ID == tun.ID {
				m.tunnels[tunIdx].ServerHostname = chosen.Hostname
				m.tunnels[tunIdx].ServerIP = chosen.Station
				m.tunnels[tunIdx].ServerPublicKey = chosen.PublicKey
				m.tunnels[tunIdx].ServerLoad = chosen.Load
				m.tunnels[tunIdx].LastRotatedAt = tun.LastRotatedAt
				_ = m.saveLocked()
			}
			m.mu.Unlock()
		}
	}

	// Clean any existing state first
	_ = m.StopTunnel(tun.Name)

	// 1. Create WireGuard interface
	if out, err := exec.Command("ip", "link", "add", "dev", tun.Name, "type", "wireguard").CombinedOutput(); err != nil {
		errMsg := fmt.Sprintf("ip link add failed: %s: %v", strings.TrimSpace(string(out)), err)
		m.setTunnelError(tun.ID, errMsg)
		return errors.New(errMsg)
	}

	// 2. Write temporary private key and configure wg
	tmpKey, err := os.CreateTemp("", "nvpn-key-*")
	if err != nil {
		return err
	}
	keyPath := tmpKey.Name()
	_, _ = tmpKey.WriteString(privKey + "\n")
	_ = tmpKey.Close()
	defer os.Remove(keyPath)

	endpoint := fmt.Sprintf("%s:%d", tun.ServerIP, tun.EndpointPort)
	wgArgs := []string{
		"set", tun.Name,
		"private-key", keyPath,
		"peer", tun.ServerPublicKey,
		"endpoint", endpoint,
		"allowed-ips", "0.0.0.0/0",
		"persistent-keepalive", strconv.Itoa(tun.PersistentKeepalive),
	}
	if out, err := exec.Command("wg", wgArgs...).CombinedOutput(); err != nil {
		_ = exec.Command("ip", "link", "del", "dev", tun.Name).Run()
		errMsg := fmt.Sprintf("wg set failed: %s: %v", strings.TrimSpace(string(out)), err)
		m.setTunnelError(tun.ID, errMsg)
		return errors.New(errMsg)
	}

	// 3. Assign IP, MTU and bring link UP
	if out, err := exec.Command("ip", "address", "add", tun.LocalIP, "dev", tun.Name).CombinedOutput(); err != nil {
		_ = exec.Command("ip", "link", "del", "dev", tun.Name).Run()
		errMsg := fmt.Sprintf("ip address add failed: %s: %v", strings.TrimSpace(string(out)), err)
		m.setTunnelError(tun.ID, errMsg)
		return errors.New(errMsg)
	}
	_ = exec.Command("ip", "link", "set", "dev", tun.Name, "mtu", strconv.Itoa(tun.MTU), "up").Run()

	// 4. Dedicated routing table & Policy Routing
	tableStr := strconv.Itoa(tun.TableID)
	_ = exec.Command("ip", "route", "replace", "default", "dev", tun.Name, "table", tableStr, "metric", "10").Run()
	if tun.KillSwitch {
		_ = exec.Command("ip", "route", "replace", "blackhole", "default", "table", tableStr, "metric", "255").Run()
	}

	m.applyPolicyRouting(tun)
	m.applyIptablesRules(tun)

	m.mu.Lock()
	m.startedAt[tun.Name] = time.Now()
	if tunIdx < len(m.tunnels) && m.tunnels[tunIdx].ID == tun.ID {
		m.tunnels[tunIdx].LastError = ""
		_ = m.saveLocked()
	}
	m.mu.Unlock()

	log.Printf("[NordVPN] Tunnel %s started -> %s (%s, load %d%%)", tun.Name, tun.ServerHostname, tun.ServerIP, tun.ServerLoad)
	return nil
}

func (m *NordVPNManager) StopTunnel(idOrName string) error {
	m.mu.Lock()
	name := idOrName
	var tun *NordVPNTunnel
	for i := range m.tunnels {
		if m.tunnels[i].ID == idOrName || strings.EqualFold(m.tunnels[i].Name, idOrName) {
			cp := m.tunnels[i]
			tun = &cp
			name = cp.Name
			break
		}
	}
	delete(m.startedAt, name)
	m.mu.Unlock()

	if tun != nil {
		m.cleanupPolicyRouting(tun)
		m.cleanupIptablesRules(tun.Name)
	} else {
		m.cleanupIptablesRules(name)
	}

	_ = exec.Command("ip", "link", "del", "dev", name).Run()
	if tun != nil {
		_ = exec.Command("ip", "route", "flush", "table", strconv.Itoa(tun.TableID)).Run()
	}
	return nil
}

func (m *NordVPNManager) ReconnectTunnel(idOrName string) error {
	m.mu.Lock()
	for i := range m.tunnels {
		if m.tunnels[i].ID == idOrName || strings.EqualFold(m.tunnels[i].Name, idOrName) {
			if m.tunnels[i].SelectionMode == "auto" {
				m.tunnels[i].ServerIP = ""
				m.tunnels[i].ServerPublicKey = ""
			}
			break
		}
	}
	m.mu.Unlock()
	return m.StartTunnel(idOrName)
}

func (m *NordVPNManager) CheckPublicIP(idOrName string) (string, error) {
	m.mu.Lock()
	name := idOrName
	for _, t := range m.tunnels {
		if t.ID == idOrName || strings.EqualFold(t.Name, idOrName) {
			name = t.Name
			break
		}
	}
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-s", "--interface", name, "--max-time", "5", "https://api.ipify.org").Output()
	if err != nil {
		return "", fmt.Errorf("public IP check failed on %s: %w", name, err)
	}
	ip := strings.TrimSpace(string(out))
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("invalid IP returned: %s", ip)
	}

	m.mu.Lock()
	for i := range m.tunnels {
		if m.tunnels[i].Name == name {
			m.tunnels[i].PublicExitIP = ip
			break
		}
	}
	m.mu.Unlock()
	return ip, nil
}

func (m *NordVPNManager) setTunnelError(id, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.tunnels {
		if m.tunnels[i].ID == id {
			m.tunnels[i].LastError = errMsg
			_ = m.saveLocked()
			break
		}
	}
}

func (m *NordVPNManager) applyPolicyRouting(tun *NordVPNTunnel) {
	m.cleanupPolicyRouting(tun)
	if tun.RoutingMode == "table_only" {
		return
	}

	tableStr := strconv.Itoa(tun.TableID)
	// Bypass rules (priority 2110) so local/management networks always stay in main table
	bypasses := tun.BypassSubnets
	if len(bypasses) == 0 && tun.RoutingMode == "default" {
		bypasses = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	for _, b := range bypasses {
		b = strings.TrimSpace(b)
		if b != "" {
			_ = exec.Command("ip", "rule", "add", "to", b, "lookup", "main", "priority", "2110").Run()
		}
	}

	// Source subnet rules (priority 2150+, before SD-WAN fwmark rules at 2201+)
	for idx, src := range tun.SourceSubnets {
		src = strings.TrimSpace(src)
		if src != "" {
			prio := strconv.Itoa(2150 + idx)
			_ = exec.Command("ip", "rule", "add", "from", src, "lookup", tableStr, "priority", prio).Run()
			// Clear stale conntrack sessions for this source so traffic switches to NordVPN immediately
			_ = exec.Command("conntrack", "-D", "-s", src).Run()
		}
	}

	// Optional fwmark rule
	if tun.FirewallMark > 0 {
		_ = exec.Command("ip", "rule", "add", "fwmark", strconv.Itoa(tun.FirewallMark), "lookup", tableStr, "priority", "2180").Run()
	}

	// Default mode: all remaining traffic (before SD-WAN 2201+)
	if tun.RoutingMode == "default" {
		_ = exec.Command("ip", "rule", "add", "from", "all", "lookup", tableStr, "priority", "2190").Run()
	}
}

func (m *NordVPNManager) cleanupPolicyRouting(tun *NordVPNTunnel) {
	tableStr := strconv.Itoa(tun.TableID)
	for i := 0; i < 64; i++ {
		if err := exec.Command("ip", "rule", "del", "lookup", tableStr).Run(); err != nil {
			break
		}
	}
	for _, prio := range []string{"2110", "10000"} {
		for i := 0; i < 32; i++ {
			if err := exec.Command("ip", "rule", "del", "priority", prio).Run(); err != nil {
				break
			}
		}
	}
}

func (m *NordVPNManager) applyIptablesRules(tun *NordVPNTunnel) {
	comment := "debtik-nvpn-" + tun.Name
	m.cleanupIptablesRules(tun.Name)

	if tun.AutoNAT {
		_ = exec.Command("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", tun.Name, "-j", "MASQUERADE", "-m", "comment", "--comment", comment).Run()
	}
	if tun.MSSClamp {
		_ = exec.Command("iptables", "-t", "mangle", "-A", "FORWARD", "-o", tun.Name, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu", "-m", "comment", "--comment", comment).Run()
	}
	if tun.UseNordDNS {
		dnsTarget := strings.TrimSpace(tun.CustomDNS)
		if dnsTarget == "" {
			dnsTarget = "103.86.96.100"
		}
		for _, src := range tun.SourceSubnets {
			src = strings.TrimSpace(src)
			if src == "" {
				continue
			}
			_ = exec.Command("iptables", "-t", "nat", "-A", "PREROUTING", "-s", src, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dnsTarget+":53", "-m", "comment", "--comment", comment).Run()
			_ = exec.Command("iptables", "-t", "nat", "-A", "PREROUTING", "-s", src, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dnsTarget+":53", "-m", "comment", "--comment", comment).Run()
		}
	}
}

func (m *NordVPNManager) cleanupIptablesRules(name string) {
	comment := "debtik-nvpn-" + name
	for _, spec := range []struct {
		table string
		chain string
	}{
		{"nat", "POSTROUTING"},
		{"nat", "PREROUTING"},
		{"mangle", "FORWARD"},
	} {
		out, err := exec.Command("iptables", "-t", spec.table, "-S", spec.chain).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, comment) && strings.HasPrefix(line, "-A ") {
				delRule := strings.Replace(line, "-A ", "-D ", 1)
				args := append([]string{"-t", spec.table}, strings.Fields(delRule)...)
				_ = exec.Command("iptables", args...).Run()
			}
		}
	}
}

func (m *NordVPNManager) startHealthMonitor() {
	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		tunnels := m.ListTunnels()
		for _, t := range tunnels {
			if t.Disabled || !t.AutoFailover || t.SelectionMode != "auto" {
				continue
			}
			// Check if tunnel is running but handshake is stale (> 3 min) or not running
			needRotate := !t.Running
			if t.Running && !t.Connected {
				if st, ok := m.startedAt[t.Name]; ok && time.Since(st) > 2*time.Minute {
					needRotate = true
				}
			}
			if needRotate {
				log.Printf("[NordVPN] Auto-failover rotating server for %s...", t.Name)
				_ = m.ReconnectTunnel(t.Name)
			}
		}
	}
}
