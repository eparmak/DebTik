package neighbor

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

const (
	MNDPPort       = 5678
	MNDPTTLSeconds = 180
)

// MNDPService listens for and parses MikroTik Neighbor Discovery Protocol packets.
type MNDPService struct {
	mu         sync.RWMutex
	neighbors  map[string]Neighbor
	pconn      *ipv4.PacketConn
	rawConn    *net.UDPConn
	stopCh     chan struct{}
	running    bool
	settingsFn func() NeighborSettings
}

func NewMNDPService(settingsFn func() NeighborSettings) *MNDPService {
	return &MNDPService{
		neighbors:  make(map[string]Neighbor),
		settingsFn: settingsFn,
	}
}

func (s *MNDPService) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}

	addr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", MNDPPort))
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to resolve MNDP addr: %w", err)
	}

	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("failed to listen on MNDP UDP %d: %w", MNDPPort, err)
	}

	pconn := ipv4.NewPacketConn(conn)
	_ = pconn.SetControlMessage(ipv4.FlagInterface, true)

	s.rawConn = conn
	s.pconn = pconn
	s.stopCh = make(chan struct{})
	s.running = true
	s.mu.Unlock()

	go s.readLoop()
	go s.announceLoop()
	go s.cleanLoop()

	return nil
}

func (s *MNDPService) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return
	}
	s.running = false
	close(s.stopCh)
	if s.pconn != nil {
		_ = s.pconn.Close()
	}
	if s.rawConn != nil {
		_ = s.rawConn.Close()
	}
}

func (s *MNDPService) GetNeighbors() []Neighbor {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	res := make([]Neighbor, 0, len(s.neighbors))
	for _, n := range s.neighbors {
		// Calculate live age
		ageSec := int(now.Sub(n.LastSeen).Seconds())
		if ageSec < 0 {
			ageSec = 0
		}
		if ageSec > MNDPTTLSeconds {
			continue // Expired
		}
		n.Age = fmt.Sprintf("%ds", ageSec)
		res = append(res, n)
	}
	return res
}

func (s *MNDPService) readLoop() {
	buf := make([]byte, 4096)
	for {
		s.mu.RLock()
		running := s.running
		pconn := s.pconn
		s.mu.RUnlock()

		if !running || pconn == nil {
			return
		}

		n, cm, src, err := pconn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}

		if n < 4 {
			continue
		}

		// Check settings
		st := s.settingsFn()
		if !st.Enabled || !st.MNDPEnabled {
			continue
		}

		// Determine interface
		ifaceName := ""
		if cm != nil && cm.IfIndex > 0 {
			if ifi, err := net.InterfaceByIndex(cm.IfIndex); err == nil {
				ifaceName = ifi.Name
			}
		}

		// Filter interface if specified
		if st.DiscoverInterfaceList != "" && st.DiscoverInterfaceList != "all" {
			if ifaceName != "" && !matchesInterfacePattern(ifaceName, st.DiscoverInterfaceList) {
				continue
			}
		}

		s.processPacket(ifaceName, src, buf[:n])
	}
}

func (s *MNDPService) processPacket(ifaceName string, src net.Addr, data []byte) {
	// MNDP header is 4 bytes:
	// bytes 0-1: sequence / type
	// bytes 2-3: ttl or flags
	payload := data[4:]

	var (
		macStr       string
		identity     string
		version      string
		platform     string
		softwareID   string
		board        string
		remoteIface  string
		ipAddr       string
		capabilities = []string{"Router"}
	)

	idx := 0
	for idx+4 <= len(payload) {
		t := binary.BigEndian.Uint16(payload[idx : idx+2])
		l := int(binary.BigEndian.Uint16(payload[idx+2 : idx+4]))
		idx += 4
		if idx+l > len(payload) {
			break
		}
		val := payload[idx : idx+l]
		idx += l

		switch t {
		case 1: // MAC Address (6 bytes)
			if len(val) == 6 {
				macStr = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", val[0], val[1], val[2], val[3], val[4], val[5])
			}
		case 5: // Identity
			identity = strings.TrimRight(string(val), "\x00")
		case 7: // Version
			version = strings.TrimRight(string(val), "\x00")
		case 8: // Platform
			platform = strings.TrimRight(string(val), "\x00")
		case 11: // Software ID
			softwareID = strings.TrimRight(string(val), "\x00")
		case 12: // Board Name
			board = strings.TrimRight(string(val), "\x00")
		case 16: // Remote Interface
			remoteIface = strings.TrimRight(string(val), "\x00")
		case 17: // IPv4
			if len(val) == 4 {
				ip := net.IP(val)
				if !ip.IsUnspecified() {
					ipAddr = ip.String()
				}
			}
		case 18: // IPv6
			if len(val) == 16 && ipAddr == "" {
				ip := net.IP(val)
				if !ip.IsUnspecified() {
					ipAddr = ip.String()
				}
			}
		}
	}

	if macStr == "" && ipAddr == "" && identity == "" {
		return
	}

	if isSelfMAC(macStr) || isSelfIP(ipAddr) {
		return
	}

	if ipAddr == "" && src != nil {
		if udpAddr, ok := src.(*net.UDPAddr); ok && udpAddr.IP != nil && !udpAddr.IP.IsUnspecified() {
			ipAddr = udpAddr.IP.String()
		}
	}

	if ifaceName == "" {
		ifaceName = "unknown"
	}

	// Build full system description
	descrParts := make([]string, 0, 4)
	if platform != "" {
		descrParts = append(descrParts, platform)
	}
	if board != "" {
		descrParts = append(descrParts, board)
	}
	if version != "" {
		descrParts = append(descrParts, "RouterOS "+version)
	}
	descr := strings.Join(descrParts, " ")
	if descr == "" {
		descr = "MikroTik RouterOS device"
	}

	key := fmt.Sprintf("%s-%s", ifaceName, macStr)
	if macStr == "" {
		key = fmt.Sprintf("%s-%s", ifaceName, ipAddr)
	}

	now := time.Now()
	neighbor := Neighbor{
		ID:                fmt.Sprintf("mndp-%s-%s", ifaceName, strings.ReplaceAll(macStr, ":", "")),
		Interface:         ifaceName,
		Protocol:          "MNDP",
		ChassisID:         macStr,
		SystemName:        identity,
		SystemDescription: descr,
		PortID:            remoteIface,
		PortDescription:   remoteIface,
		ManagementIP:      ipAddr,
		Capabilities:      capabilities,
		Board:             board,
		SoftwareID:        softwareID,
		Version:           version,
		Age:               "0s",
		DiscoveredAt:      now.Format("15:04:05"),
		LastSeen:          now,
	}

	s.mu.Lock()
	s.neighbors[key] = neighbor
	s.mu.Unlock()
}

func (s *MNDPService) announceLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	// Initial announcement shortly after start
	time.Sleep(2 * time.Second)
	s.sendAnnounce()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.sendAnnounce()
		}
	}
}

func (s *MNDPService) sendAnnounce() {
	st := s.settingsFn()
	if !st.Enabled || !st.MNDPEnabled || st.ReceiveOnly {
		return
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "DebTik"
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}

	dstAddr := &net.UDPAddr{
		IP:   net.IPv4bcast,
		Port: MNDPPort,
	}

	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if st.DiscoverInterfaceList != "" && st.DiscoverInterfaceList != "all" {
			if !matchesInterfacePattern(ifi.Name, st.DiscoverInterfaceList) {
				continue
			}
		}

		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}

		var (
			bestIPv4 net.IP
			bestIPv6 net.IP
		)
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				if bestIPv4 == nil {
					bestIPv4 = ip4
				}
			} else if bestIPv6 == nil && !ipNet.IP.IsLinkLocalUnicast() {
				bestIPv6 = ipNet.IP
			}
		}

		// Build packet
		pkt := buildMNDPPacket(ifi.HardwareAddr, hostname, "DebTik Linux Router", "DebTik", "x86_64", ifi.Name, bestIPv4, bestIPv6)

		// Create a transient local sender bound to interface IP or broadcast
		sendConn, err := net.DialUDP("udp4", nil, dstAddr)
		if err == nil {
			_, _ = sendConn.Write(pkt)
			_ = sendConn.Close()
		}
	}
}

func (s *MNDPService) cleanLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			now := time.Now()
			for k, n := range s.neighbors {
				if now.Sub(n.LastSeen) > MNDPTTLSeconds*time.Second {
					delete(s.neighbors, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func buildMNDPPacket(mac net.HardwareAddr, identity, version, platform, board, ifaceName string, ip4 net.IP, ip6 net.IP) []byte {
	buf := make([]byte, 0, 512)
	// 4 bytes header: seq (0), flags (0)
	buf = append(buf, 0x00, 0x00, 0x00, 0x00)

	appendTLV := func(t uint16, val []byte) {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], t)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
		buf = append(buf, hdr...)
		buf = append(buf, val...)
	}

	if len(mac) == 6 {
		appendTLV(1, mac)
	}
	if identity != "" {
		appendTLV(5, []byte(identity))
	}
	if version != "" {
		appendTLV(7, []byte(version))
	}
	if platform != "" {
		appendTLV(8, []byte(platform))
	}
	if board != "" {
		appendTLV(12, []byte(board))
	}
	if ifaceName != "" {
		appendTLV(16, []byte(ifaceName))
	}
	if ip4 != nil {
		appendTLV(17, ip4.To4())
	}
	if ip6 != nil {
		appendTLV(18, ip6.To16())
	}

	return buf
}

func matchesInterfacePattern(ifaceName, pattern string) bool {
	patterns := strings.Split(pattern, ",")
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" || p == "all" || p == "*" {
			return true
		}
		if strings.HasSuffix(p, "*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(ifaceName, prefix) {
				return true
			}
		} else if strings.EqualFold(ifaceName, p) {
			return true
		}
	}
	return false
}

func isSelfMAC(macStr string) bool {
	if macStr == "" {
		return false
	}
	hw, err := net.ParseMAC(macStr)
	if err != nil {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, ifi := range ifaces {
		if len(ifi.HardwareAddr) > 0 && ifi.HardwareAddr.String() == hw.String() {
			return true
		}
	}
	return false
}

func isSelfIP(ipStr string) bool {
	if ipStr == "" {
		return false
	}
	targetIP := net.ParseIP(ipStr)
	if targetIP == nil {
		return false
	}
	if targetIP.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.Equal(targetIP) {
			return true
		}
	}
	return false
}
