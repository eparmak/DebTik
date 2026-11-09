package aerohub

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"debtik/internal/aerotun"
)

const StoragePath = "/etc/debtik/vpn/aerohub.json"

// Config is the centralized AeroHUB policy. Each registered user receives a
// dedicated AeroTUN v3 peer/listener and the current route/DNS policy.
type Config struct {
	Name            string   `json:"name"`
	Endpoint        string   `json:"endpoint"`
	ControlURL      string   `json:"control_url"`
	TLSCAName       string   `json:"tls_ca_name,omitempty"`
	IgnoreTLSVerify bool     `json:"ignore_tls_verify,omitempty"`
	ListenAddress   string   `json:"listen_address"`
	Network         string   `json:"network"`
	GatewayIP       string   `json:"gateway_ip,omitempty"`
	PortStart       int      `json:"port_start"`
	MTU             int      `json:"mtu"`
	Compression     bool     `json:"compression"`
	PushRoutes      []string `json:"push_routes"`
	PushDNS         []string `json:"push_dns"`
}

type Client struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Interface         string    `json:"interface"`
	Subnet            string    `json:"subnet"`
	ServerAddress     string    `json:"server_address"`
	ClientAddress     string    `json:"client_address"`
	ListenPort        int       `json:"listen_port"`
	PublicKey         string    `json:"public_key"`
	PeerPublicKey     string    `json:"peer_public_key"`
	PSK               string    `json:"-"`
	PrivateKey        string    `json:"-"`
	ClientToken       string    `json:"-"`
	Disabled          bool      `json:"disabled"`
	Running           bool      `json:"running"`
	Connected         bool      `json:"connected"`
	Compression       bool      `json:"compression,omitempty"`
	CompressionRatio  string    `json:"compression_ratio,omitempty"`
	CompressedPackets uint64    `json:"compressed_packets,omitempty"`
	RxBytes           uint64    `json:"rx_bytes,omitempty"`
	TxBytes           uint64    `json:"tx_bytes,omitempty"`
	ProfileReady      bool      `json:"profile_ready,omitempty"`
	LastHandshake     string    `json:"last_handshake,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

type ClientProfile struct {
	Name            string   `json:"name"`
	Interface       string   `json:"interface"`
	Protocol        int      `json:"protocol_version"`
	Endpoint        string   `json:"endpoint"`
	ControlURL      string   `json:"control_url"`
	TLSCAName       string   `json:"tls_ca_name,omitempty"`
	TLSCAPEM        string   `json:"tls_ca_pem,omitempty"`
	IgnoreTLSVerify bool     `json:"ignore_tls_verify,omitempty"`
	ListenPort      int      `json:"listen_port"`
	LocalAddress    string   `json:"local_address"`
	PeerAddress     string   `json:"peer_address"`
	GatewayIP       string   `json:"gateway_ip,omitempty"`
	PrivateKey      string   `json:"private_key"`
	ClientToken     string   `json:"client_token"`
	PublicKey       string   `json:"public_key"`
	PeerPublicKey   string   `json:"peer_public_key"`
	PSK             string   `json:"psk"`
	MTU             int      `json:"mtu"`
	Compression     bool     `json:"compression"`
	PushRoutes      []string `json:"push_routes"`
	PushDNS         []string `json:"push_dns"`
	Revision        uint64   `json:"revision"`
}

type diskState struct {
	Config   Config         `json:"config"`
	Clients  []storedClient `json:"clients"`
	Revision uint64         `json:"revision"`
}

// Client hides credentials from API JSON. Persist them through this private
// disk-only representation so they survive service restarts.
type storedClient struct {
	Client
	PSK         string `json:"psk,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	ClientToken string `json:"client_token,omitempty"`
}

type Manager struct {
	mu         sync.RWMutex
	path       string
	tunnels    *aerotun.Manager
	config     Config
	clients    map[string]Client
	revision   uint64
	gatewayErr string
}

func NewManager(tunnels *aerotun.Manager) *Manager { return NewManagerWithPath(StoragePath, tunnels) }
func NewManagerWithPath(path string, tunnels *aerotun.Manager) *Manager {
	m := &Manager{path: path, tunnels: tunnels, clients: make(map[string]Client), config: Config{Name: "AeroHUB", ListenAddress: "0.0.0.0", Network: "10.230.0.0/16", PortStart: 53000, MTU: aerotun.DefaultMTU}}
	if b, err := os.ReadFile(path); err == nil {
		var state diskState
		if json.Unmarshal(b, &state) == nil {
			if validConfig(state.Config) == nil {
				m.config = state.Config
			}
			m.revision = state.Revision
			for _, stored := range state.Clients {
				c := stored.Client
				c.PSK, c.PrivateKey, c.ClientToken = stored.PSK, stored.PrivateKey, stored.ClientToken
				m.clients[c.ID] = c
			}
		}
	}
	if m.config.GatewayIP != "" {
		if err := ensureGatewayInterface(m.config.GatewayIP, m.config.Network); err != nil {
			m.gatewayErr = err.Error()
		}
	}
	return m
}

func validConfig(c Config) error {
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("hub name is required")
	}
	if c.ListenAddress == "" {
		c.ListenAddress = "0.0.0.0"
	}
	ip := net.ParseIP(c.ListenAddress)
	if ip == nil {
		return fmt.Errorf("listen address must be an IP address")
	}
	prefix, err := netip.ParsePrefix(c.Network)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("hub network must be an IPv4 prefix")
	}
	if c.GatewayIP == "" && (prefix.Bits() > 24 || prefix.Bits() < 16) {
		return fmt.Errorf("legacy per-client allocation requires a pool from /16 through /24; configure a hub gateway for other masks")
	}
	if c.GatewayIP != "" && (prefix.Bits() > 30 || prefix.Bits() < 8) {
		return fmt.Errorf("hub network with a shared gateway must be an IPv4 prefix from /8 through /30")
	}
	if c.GatewayIP != "" {
		gateway, err := netip.ParseAddr(strings.TrimSpace(c.GatewayIP))
		if err != nil || !gateway.Is4() || !prefix.Contains(gateway) {
			return fmt.Errorf("hub gateway IP must be an IPv4 address inside the tunnel address pool")
		}
		base := binaryIPv4(prefix.Masked().Addr())
		last := base | (uint32(1)<<(32-prefix.Bits()) - 1)
		if binaryIPv4(gateway) == base || binaryIPv4(gateway) == last {
			return fmt.Errorf("hub gateway IP cannot be the network or broadcast address")
		}
	}
	if c.PortStart < 1024 || c.PortStart > 64535 {
		return fmt.Errorf("first UDP port must be 1024-64535")
	}
	if c.MTU < 576 || c.MTU > 9000 {
		return fmt.Errorf("MTU must be 576-9000")
	}
	if c.Endpoint != "" {
		host := strings.Trim(c.Endpoint, "[]")
		if strings.ContainsAny(host, "/ \t\r\n") || net.ParseIP(host) == nil && !validHostname(host) {
			return fmt.Errorf("endpoint must be a hostname or IP address (UDP port is allocated per client)")
		}
	}
	if c.ControlURL != "" {
		u, err := url.Parse(c.ControlURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return fmt.Errorf("control URL must be an HTTPS URL without user info or fragment")
		}
	}
	for _, route := range c.PushRoutes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return fmt.Errorf("invalid pushed route %q", route)
		}
		if !prefix.Addr().Is4() {
			return fmt.Errorf("AeroHUB currently supports IPv4 pushed routes only")
		}
		if c.GatewayIP != "" {
			pool := netip.MustParsePrefix(c.Network).Masked()
			pushed := prefix.Masked()
			if pool.Overlaps(pushed) && !(pushed.Bits() < pool.Bits() && pushed.Contains(pool.Addr())) {
				return fmt.Errorf("tunnel address pool overlaps pushed route %s; only a broader aggregate route may contain the pool", route)
			}
		}
	}
	for _, dns := range c.PushDNS {
		if net.ParseIP(dns) == nil {
			return fmt.Errorf("invalid pushed DNS address %q", dns)
		}
	}
	return nil
}

func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.config
	c.PushRoutes = append([]string(nil), c.PushRoutes...)
	c.PushDNS = append([]string(nil), c.PushDNS...)
	return c
}
func (m *Manager) UpdateConfig(c Config) error {
	if err := validConfig(c); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.clients) > 0 && (c.Network != m.config.Network || c.GatewayIP != m.config.GatewayIP || c.PortStart != m.config.PortStart || c.ListenAddress != m.config.ListenAddress) {
		return fmt.Errorf("network, gateway IP, listen address and first port cannot change while clients exist; remove clients first")
	}
	if len(m.clients) > 0 && (c.Endpoint == "" || c.ControlURL == "") {
		return fmt.Errorf("public UDP endpoint and HTTPS control URL are required while clients exist")
	}
	previous, previousRevision := m.config, m.revision
	if c.GatewayIP != "" {
		if err := ensureGatewayInterface(c.GatewayIP, c.Network); err != nil {
			return err
		}
	} else if previous.GatewayIP != "" {
		if err := removeGatewayInterface(); err != nil {
			return err
		}
	}
	compressionChanged := c.Compression != previous.Compression
	m.config = c
	m.revision++
	if compressionChanged && m.tunnels != nil {
		for _, client := range m.clients {
			if tunnel, ok := m.tunnels.Get("aerohub-" + client.ID); ok {
				tunnel.Compression = c.Compression
				_, _ = m.tunnels.Save(tunnel)
			}
		}
	}
	if err := m.saveLocked(); err != nil {
		m.config, m.revision = previous, previousRevision
		if compressionChanged && m.tunnels != nil {
			for _, client := range m.clients {
				if tunnel, ok := m.tunnels.Get("aerohub-" + client.ID); ok {
					tunnel.Compression = previous.Compression
					_, _ = m.tunnels.Save(tunnel)
				}
			}
		}
		if previous.GatewayIP != "" {
			_ = ensureGatewayInterface(previous.GatewayIP, previous.Network)
		} else if c.GatewayIP != "" {
			_ = removeGatewayInterface()
		}
		return err
	}
	m.gatewayErr = ""
	return nil
}
func (m *Manager) ListClients() []Client {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Client, 0, len(m.clients))
	for _, c := range m.clients {
		c.ProfileReady = c.PSK != "" && c.PrivateKey != "" && c.ClientToken != ""
		c.PSK = ""
		c.PrivateKey = ""
		c.ClientToken = ""
		if m.tunnels != nil {
			if live, ok := m.tunnels.Get("aerohub-" + c.ID); ok {
				c.Running, c.Connected, c.LastHandshake = live.Running, live.Connected, live.LastHandshake
				c.Compression = live.Compression
				c.CompressionRatio = live.CompressionRatio
				c.CompressedPackets = live.CompressedPackets
				c.RxBytes = live.RxBytes
				c.TxBytes = live.TxBytes
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}
func (m *Manager) CreateClient(name string) (Client, ClientProfile, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return Client{}, ClientProfile{}, fmt.Errorf("client name must be 1-64 characters")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config.Endpoint == "" {
		return Client{}, ClientProfile{}, fmt.Errorf("configure the public hub endpoint before adding clients")
	}
	if m.config.ControlURL == "" {
		return Client{}, ClientProfile{}, fmt.Errorf("configure the HTTPS control URL before adding clients")
	}
	if m.config.GatewayIP != "" {
		if err := ensureGatewayInterface(m.config.GatewayIP, m.config.Network); err != nil {
			m.gatewayErr = err.Error()
			return Client{}, ClientProfile{}, fmt.Errorf("configure AeroHUB gateway interface: %w", err)
		}
		m.gatewayErr = ""
	}
	for _, c := range m.clients {
		if strings.EqualFold(c.Name, name) {
			return Client{}, ClientProfile{}, fmt.Errorf("client name already exists")
		}
	}
	prefix, _ := netip.ParsePrefix(m.config.Network)
	bits := prefix.Bits()
	base := binaryIPv4(prefix.Masked().Addr())
	index := len(m.clients)
	var subnet netip.Prefix
	var serverIP, clientIP netip.Addr
	if m.config.GatewayIP != "" {
		last := base | (uint32(1)<<(32-bits) - 1)
		used := map[uint32]bool{binaryIPv4(netip.MustParseAddr(m.config.GatewayIP)): true, base: true, last: true}
		usedIndex := make(map[int]bool)
		for _, c := range m.clients {
			if addr, err := netip.ParsePrefix(c.ClientAddress); err == nil {
				used[binaryIPv4(addr.Addr())] = true
			}
			if slot := c.ListenPort - m.config.PortStart; slot >= 0 {
				usedIndex[slot] = true
			}
		}
		index = 0
		for usedIndex[index] {
			index++
		}
		allocated := uint32(0)
		for candidate := base + 1; candidate < last; candidate++ {
			if !used[candidate] {
				allocated = candidate
				break
			}
		}
		if allocated == 0 {
			return Client{}, ClientProfile{}, fmt.Errorf("hub address pool is full")
		}
		clientIP = netip.AddrFrom4(uint32IPv4(allocated))
		serverIP = netip.MustParseAddr(m.config.GatewayIP)
		subnet = prefix.Masked()
	} else {
		blockSize := uint32(1) << (32 - (bits + 2))
		used := make(map[int]bool)
		for _, c := range m.clients {
			if s, err := netip.ParsePrefix(c.Subnet); err == nil {
				used[int((binaryIPv4(s.Masked().Addr())-base)/blockSize)] = true
			}
		}
		for used[index] {
			index++
		}
		if uint64(index+1)*uint64(blockSize) > uint64(1)<<(32-bits) {
			return Client{}, ClientProfile{}, fmt.Errorf("hub address pool is full")
		}
		netAddr := netip.AddrFrom4(uint32IPv4(base + uint32(index)*blockSize))
		subnet = netip.PrefixFrom(netAddr, bits+2).Masked()
		serverIP = netip.AddrFrom4(uint32IPv4(base + uint32(index)*blockSize + 1))
		clientIP = netip.AddrFrom4(uint32IPv4(base + uint32(index)*blockSize + 2))
	}
	serverPrivate, serverPublic, err := aerotun.GenerateIdentity()
	if err != nil {
		return Client{}, ClientProfile{}, err
	}
	clientPrivate, clientPublic, err := aerotun.GenerateIdentity()
	if err != nil {
		return Client{}, ClientProfile{}, err
	}
	psk, err := aerotun.GenerateSecureKey()
	if err != nil {
		return Client{}, ClientProfile{}, err
	}
	idbuf := make([]byte, 12)
	if _, err = rand.Read(idbuf); err != nil {
		return Client{}, ClientProfile{}, err
	}
	ifName := fmt.Sprintf("aehub%d", index)
	port := m.config.PortStart + index
	if port > 65535 {
		return Client{}, ClientProfile{}, fmt.Errorf("no listener ports available")
	}
	tokenBytes := make([]byte, 32)
	if _, err = rand.Read(tokenBytes); err != nil {
		return Client{}, ClientProfile{}, err
	}
	c := Client{ID: hex.EncodeToString(idbuf), Name: name, Interface: ifName, Subnet: subnet.String(), ServerAddress: serverIP.String() + "/32", ClientAddress: clientIP.String() + "/32", ListenPort: port, PublicKey: serverPublic, PeerPublicKey: clientPublic, PSK: psk, PrivateKey: clientPrivate, ClientToken: hex.EncodeToString(tokenBytes), CreatedAt: time.Now().UTC()}
	if m.tunnels == nil {
		return Client{}, ClientProfile{}, fmt.Errorf("AeroTUN manager is unavailable")
	}
	_, err = m.tunnels.Save(aerotun.TunnelInstance{ID: "aerohub-" + c.ID, Name: ifName, Mode: "server", ListenPort: port, ListenAddress: m.config.ListenAddress, LocalAddress: c.ServerAddress, NoLocalAddress: m.config.GatewayIP != "", PeerAddress: clientIP.String(), PSK: psk, Protocol: 3, PrivateKey: serverPrivate, PublicKey: serverPublic, PeerPublicKey: clientPublic, AllowedIPs: []string{clientIP.String() + "/32"}, MTU: m.config.MTU, Compression: m.config.Compression})
	if err != nil {
		return Client{}, ClientProfile{}, err
	}
	m.clients[c.ID] = c
	m.revision++
	if err = m.saveLocked(); err != nil {
		delete(m.clients, c.ID)
		_ = m.tunnels.Delete("aerohub-" + c.ID)
		m.revision--
		return Client{}, ClientProfile{}, err
	}
	return publicClient(c), m.profileLocked(c), nil
}
func (m *Manager) DeleteClient(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	client, ok := m.clients[id]
	if !ok {
		return fmt.Errorf("client not found")
	}
	var tunnel aerotun.TunnelInstance
	hasTunnel := false
	if m.tunnels != nil {
		tunnel, hasTunnel = m.tunnels.Get("aerohub-" + id)
		if err := m.tunnels.Delete("aerohub-" + id); err != nil {
			return err
		}
	}
	delete(m.clients, id)
	previousRevision := m.revision
	m.revision++
	if err := m.saveLocked(); err != nil {
		m.clients[id] = client
		m.revision = previousRevision
		if hasTunnel {
			_, _ = m.tunnels.Save(tunnel)
		}
		return err
	}
	return nil
}
func (m *Manager) SetClientDisabled(id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return fmt.Errorf("client not found")
	}
	if m.tunnels == nil {
		return fmt.Errorf("AeroTUN manager is unavailable")
	}
	t, ok := m.tunnels.Get("aerohub-" + id)
	if !ok {
		return fmt.Errorf("AeroTUN peer configuration is missing")
	}
	previous := c
	t.Disabled = disabled
	if _, err := m.tunnels.Save(t); err != nil {
		return err
	}
	c.Disabled = disabled
	m.clients[id] = c
	previousRevision := m.revision
	m.revision++
	if err := m.saveLocked(); err != nil {
		previousTunnel := t
		previousTunnel.Disabled = previous.Disabled
		_, _ = m.tunnels.Save(previousTunnel)
		m.clients[id] = previous
		m.revision = previousRevision
		return err
	}
	return nil
}
func (m *Manager) Profile(id string) (ClientProfile, error) {
	profile, _, err := m.ProfileWithCredentialRepair(id)
	return profile, err
}

// ProfileWithCredentialRepair reissues credentials for legacy records whose
// secrets were lost by the old disk format, then returns a usable profile.
func (m *Manager) ProfileWithCredentialRepair(id string) (ClientProfile, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return ClientProfile{}, false, fmt.Errorf("client not found")
	}
	if c.Disabled {
		return ClientProfile{}, false, fmt.Errorf("client is disabled")
	}
	if m.config.Endpoint == "" || m.config.ControlURL == "" {
		return ClientProfile{}, false, fmt.Errorf("hub endpoint and HTTPS control URL must be configured")
	}
	reissued := c.PrivateKey == "" || c.PSK == "" || c.ClientToken == ""
	if reissued {
		if err := m.reissueCredentialsLocked(id, &c); err != nil {
			return ClientProfile{}, false, err
		}
	}
	return m.profileLocked(c), reissued, nil
}

func (m *Manager) reissueCredentialsLocked(id string, c *Client) error {
	if m.tunnels == nil {
		return fmt.Errorf("AeroTUN manager is unavailable; cannot reissue client credentials")
	}
	tunnelID := "aerohub-" + id
	tunnel, ok := m.tunnels.Get(tunnelID)
	if !ok {
		return fmt.Errorf("AeroTUN peer configuration is missing; delete and recreate this client")
	}
	clientPrivate, clientPublic, err := aerotun.GenerateIdentity()
	if err != nil {
		return err
	}
	psk, err := aerotun.GenerateSecureKey()
	if err != nil {
		return err
	}
	tokenBytes := make([]byte, 32)
	if _, err = rand.Read(tokenBytes); err != nil {
		return err
	}
	previousClient := *c
	previousTunnel := tunnel
	previousRevision := m.revision
	tunnel.PSK = psk
	tunnel.PeerPublicKey = clientPublic
	if _, err = m.tunnels.Save(tunnel); err != nil {
		if _, rollbackErr := m.tunnels.Save(previousTunnel); rollbackErr != nil {
			return fmt.Errorf("update AeroTUN peer credentials: %v; restoring previous peer also failed: %w", err, rollbackErr)
		}
		return fmt.Errorf("update AeroTUN peer credentials: %w", err)
	}
	c.PrivateKey = clientPrivate
	c.PeerPublicKey = clientPublic
	c.PSK = psk
	c.ClientToken = hex.EncodeToString(tokenBytes)
	m.clients[id] = *c
	m.revision++
	if err = m.saveLocked(); err != nil {
		m.clients[id] = previousClient
		m.revision = previousRevision
		*c = previousClient
		if _, rollbackErr := m.tunnels.Save(previousTunnel); rollbackErr != nil {
			return fmt.Errorf("save reissued credentials: %v; restoring previous peer also failed: %w", err, rollbackErr)
		}
		return fmt.Errorf("save reissued credentials: %w", err)
	}
	return nil
}
func (m *Manager) ProfileForToken(token string) (ClientProfile, error) {
	if len(token) != 64 {
		return ClientProfile{}, fmt.Errorf("invalid client token")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.clients {
		if c.ClientToken == token && !c.Disabled {
			if m.config.Endpoint == "" || m.config.ControlURL == "" {
				return ClientProfile{}, fmt.Errorf("hub endpoint and HTTPS control URL must be configured")
			}
			p := m.profileLocked(c)
			p.ClientToken = ""
			return p, nil
		}
	}
	return ClientProfile{}, fmt.Errorf("invalid or revoked client token")
}
func (m *Manager) profileLocked(c Client) ClientProfile {
	prefix, _ := netip.ParsePrefix(c.ClientAddress)
	serverIP, _ := netip.ParsePrefix(c.ServerAddress)
	clientInterface := strings.TrimSuffix(c.Interface, "0") + "c"
	if len(clientInterface) > 12 {
		clientInterface = clientInterface[:12]
	}
	localAddress := prefix.String()
	if m.config.GatewayIP != "" {
		pool, _ := netip.ParsePrefix(m.config.Network)
		localAddress = prefix.Addr().String() + "/" + fmt.Sprint(pool.Bits())
	}
	return ClientProfile{Name: c.Name, Interface: clientInterface, Protocol: 3, Endpoint: net.JoinHostPort(strings.Trim(m.config.Endpoint, "[]"), fmt.Sprint(c.ListenPort)), ControlURL: strings.TrimRight(m.config.ControlURL, "/"), TLSCAName: m.config.TLSCAName, IgnoreTLSVerify: m.config.IgnoreTLSVerify, ListenPort: c.ListenPort, LocalAddress: localAddress, PeerAddress: serverIP.Addr().String(), GatewayIP: m.config.GatewayIP, PrivateKey: c.PrivateKey, ClientToken: c.ClientToken, PublicKey: c.PeerPublicKey, PeerPublicKey: c.PublicKey, PSK: c.PSK, MTU: m.config.MTU, Compression: m.config.Compression, PushRoutes: append([]string(nil), m.config.PushRoutes...), PushDNS: append([]string(nil), m.config.PushDNS...), Revision: m.revision}
}
func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0755); err != nil {
		return err
	}
	state := diskState{Config: m.config, Revision: m.revision}
	for _, c := range m.clients {
		state.Clients = append(state.Clients, storedClient{Client: c, PSK: c.PSK, PrivateKey: c.PrivateKey, ClientToken: c.ClientToken})
	}
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(m.path), ".aerohub-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), m.path)
}
func publicClient(c Client) Client {
	c.ProfileReady = c.PSK != "" && c.PrivateKey != "" && c.ClientToken != ""
	c.PSK = ""
	c.PrivateKey = ""
	c.ClientToken = ""
	return c
}
func binaryIPv4(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
func uint32IPv4(v uint32) [4]byte {
	return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
func validHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
