package webfilter

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

type DNSServer struct {
	manager  *Manager
	udpConn  *net.UDPConn
	tcpL     *net.TCPListener
	stopChan chan struct{}
	wg       sync.WaitGroup
	running  bool
	mu       sync.Mutex
}

func NewDNSServer(m *Manager) *DNSServer {
	return &DNSServer{
		manager:  m,
		stopChan: make(chan struct{}),
	}
}

func (s *DNSServer) Start(port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return nil
	}

	udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listen UDP :%d failed: %w", port, err)
	}

	packetConn := ipv4.NewPacketConn(udpConn)
	if err := packetConn.SetControlMessage(ipv4.FlagDst, true); err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("enable DNS destination metadata: %w", err)
	}

	tcpAddr, err := net.ResolveTCPAddr("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		_ = udpConn.Close()
		return err
	}
	tcpL, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen TCP :%d failed: %w", port, err)
	}

	s.udpConn = udpConn
	s.tcpL = tcpL
	s.stopChan = make(chan struct{})
	s.running = true

	// Worker pool for UDP queries
	s.wg.Add(1)
	go s.serveUDP(packetConn)

	s.wg.Add(1)
	go s.serveTCP()

	log.Printf("[WebFilter] DNS Filter server listening on 0.0.0.0:%d (UDP/TCP)", port)
	return nil
}

func (s *DNSServer) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	close(s.stopChan)
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	if s.tcpL != nil {
		_ = s.tcpL.Close()
	}
	s.mu.Unlock()

	s.wg.Wait()
	log.Printf("[WebFilter] DNS Filter server stopped")
}

func (s *DNSServer) serveUDP(packetConn *ipv4.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 4096)

	for {
		select {
		case <-s.stopChan:
			return
		default:
		}

		n, control, remoteAddr, err := packetConn.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.stopChan:
				return
			default:
				continue
			}
		}

		reqBytes := make([]byte, n)
		copy(reqBytes, buf[:n])

		// A wildcard-bound UDP socket otherwise chooses an outbound source address
		// by route. REDIRECT may have selected a different local address, so
		// conntrack cannot reverse NAT unless we reply from the destination IP.
		var localIP net.IP
		if control != nil {
			localIP = append(net.IP(nil), control.Dst...)
		}
		go func(raw []byte, addr net.Addr, localIP net.IP) {
			resp := s.handleQuery(raw, addr, "udp")
			if resp != nil {
				var outControl *ipv4.ControlMessage
				if localIP != nil {
					outControl = &ipv4.ControlMessage{Src: localIP}
				}
				if _, err := packetConn.WriteTo(resp, outControl, addr); err != nil {
					log.Printf("[WebFilter] DNS response to %s failed: %v", addr, err)
				}
			}
		}(reqBytes, remoteAddr, localIP)
	}
}

func (s *DNSServer) serveTCP() {
	defer s.wg.Done()

	for {
		select {
		case <-s.stopChan:
			return
		default:
		}

		conn, err := s.tcpL.Accept()
		if err != nil {
			select {
			case <-s.stopChan:
				return
			default:
				continue
			}
		}

		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))

			// Read 2-byte TCP length
			lenBuf := make([]byte, 2)
			if _, err := ioReadFull(c, lenBuf); err != nil {
				return
			}
			msgLen := int(lenBuf[0])<<8 | int(lenBuf[1])
			if msgLen <= 0 || msgLen > 4096 {
				return
			}

			reqBuf := make([]byte, msgLen)
			if _, err := ioReadFull(c, reqBuf); err != nil {
				return
			}

			resp := s.handleQuery(reqBuf, c.RemoteAddr(), "tcp")
			if resp != nil {
				respLen := len(resp)
				outBuf := make([]byte, 2+respLen)
				outBuf[0] = byte(respLen >> 8)
				outBuf[1] = byte(respLen)
				copy(outBuf[2:], resp)
				_, _ = c.Write(outBuf)
			}
		}(conn)
	}
}

func ioReadFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

// handleQuery parses DNS message, applies policy, and returns answer or forwards upstream
func (s *DNSServer) handleQuery(raw []byte, remoteAddr net.Addr, proto string) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil
	}

	if msg.Header.Response || len(msg.Questions) == 0 {
		return nil
	}

	clientIP := extractClientIP(remoteAddr)
	atomic.AddUint64(&s.manager.queriesTotal, 1)

	q := msg.Questions[0]
	qName := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	qType := q.Type

	// 1. Check if client IP is in Bypass List
	if s.manager.IsClientBypassed(clientIP) {
		return s.forwardUpstream(raw, proto)
	}

	// 1b. Mozilla & Chromium Canary Domain check for DoH (RFC standard)
	// Returning NXDOMAIN instructs browsers to disable opportunistic DoH so that parental control / web filtering functions properly.
	if qName == "use-application-dns.net" {
		res := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:                 msg.Header.ID,
				Response:           true,
				Authoritative:      true,
				RecursionDesired:   msg.Header.RecursionDesired,
				RecursionAvailable: true,
				RCode:              dnsmessage.RCodeNameError,
			},
			Questions: []dnsmessage.Question{q},
		}
		if packed, err := res.Pack(); err == nil {
			return packed
		}
	}

	// 3. Custom Whitelist Check
	if s.manager.IsWhitelisted(qName) {
		s.manager.RecordLog(clientIP, qName, "", "Whitelist", "allowed", "whitelist")
		return s.forwardUpstream(raw, proto)
	}

	// 4. Custom Blacklist Check
	if s.manager.IsBlacklisted(qName) {
		atomic.AddUint64(&s.manager.queriesBlocked, 1)
		s.manager.RecordLog(clientIP, qName, "Blacklist", "Custom Rule", "blocked", "blacklist")
		s.manager.RecordRecentBlock(clientIP, qName, "Blacklist", "Custom Rule", "blacklist")
		return s.buildBlockedResponse(msg, q, clientIP)
	}

	// Evaluate every matching category, including parent domains.
	categories := s.manager.trie.MatchCategories(qName)
	category := ""
	if len(categories) > 0 {
		category = categories[0]
	}
	policy := s.manager.FindPolicyForClient(clientIP)
	if policy != nil && policy.Enabled {
		for _, candidate := range categories {
			if s.manager.IsPolicyBlockingCategory(policy, candidate) {
				atomic.AddUint64(&s.manager.queriesBlocked, 1)
				catDisplayName := s.manager.GetCategoryDisplayName(candidate)
				s.manager.RecordLog(clientIP, qName, catDisplayName, policy.Name, "blocked", "category")
				s.manager.RecordRecentBlock(clientIP, qName, catDisplayName, policy.Name, "category")
				return s.buildBlockedResponse(msg, q, clientIP)
			}
		}
	}

	// 2. SafeSearch Check
	if s.manager.IsSafeSearchEnabled() {
		if ipTarget, isSafe := getSafeSearchTarget(qName, qType); isSafe {
			s.manager.RecordLog(clientIP, qName, "", "SafeSearch", "allowed", "safesearch")
			return s.buildIPResponse(msg, q, ipTarget)
		}
	}

	// 7. Allowed - Forward to upstream DNS (dnsmasq on 127.0.0.1:53)
	s.manager.RecordLog(clientIP, qName, category, func() string {
		if policy != nil {
			return policy.Name
		}
		return "Default"
	}(), "allowed", "normal")

	return s.forwardUpstream(raw, proto)
}

func (s *DNSServer) forwardUpstream(raw []byte, proto string) (response []byte) {
	defer func() {
		if response != nil {
			return
		}
		var request dnsmessage.Message
		if err := request.Unpack(raw); err != nil {
			return
		}
		log.Printf("[WebFilter] upstream DNS request failed (upstream=%s, protocol=%s)", s.manager.GetUpstreamDNS(), proto)
		request.Header.Response = true
		request.Header.RCode = dnsmessage.RCodeServerFailure
		request.Answers = nil
		request.Authorities = nil
		request.Additionals = nil
		response, _ = request.Pack()
	}()
	upstream := s.manager.GetUpstreamDNS()
	if upstream == "" {
		upstream = "127.0.0.1:53"
	}

	if proto == "tcp" {
		conn, err := net.DialTimeout("tcp", upstream, 2*time.Second)
		if err != nil {
			return nil
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		reqLen := len(raw)
		outBuf := make([]byte, 2+reqLen)
		outBuf[0] = byte(reqLen >> 8)
		outBuf[1] = byte(reqLen)
		copy(outBuf[2:], raw)
		if _, err := conn.Write(outBuf); err != nil {
			return nil
		}

		lenBuf := make([]byte, 2)
		if _, err := ioReadFull(conn, lenBuf); err != nil {
			return nil
		}
		respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
		respBuf := make([]byte, respLen)
		if _, err := ioReadFull(conn, respBuf); err != nil {
			return nil
		}
		return respBuf
	}

	// UDP forward
	conn, err := net.DialTimeout("udp", upstream, 2*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(raw); err != nil {
		return nil
	}

	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return nil
	}
	return respBuf[:n]
}

func (s *DNSServer) buildBlockedResponse(reqMsg dnsmessage.Message, q dnsmessage.Question, clientIP string) []byte {
	action := s.manager.GetBlockedAction()

	var rcode dnsmessage.RCode = dnsmessage.RCodeSuccess
	if action == "nxdomain" {
		rcode = dnsmessage.RCodeNameError
	}

	res := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 reqMsg.Header.ID,
			Response:           true,
			Authoritative:      true,
			RecursionDesired:   reqMsg.Header.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{q},
	}

	if action != "nxdomain" {
		var targetIP net.IP
		if action == "sinkhole" {
			targetIP = net.IPv4zero
		} else { // "blockpage" or default
			targetIP = s.manager.GetRouterIPForClient(clientIP)
		}

		if q.Type == dnsmessage.TypeA {
			var a [4]byte
			if targetIP != nil && targetIP.To4() != nil {
				copy(a[:], targetIP.To4())
			}
			res.Answers = []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: a},
				},
			}
		} else if q.Type == dnsmessage.TypeAAAA {
			var aaaa [16]byte
			if targetIP != nil && targetIP.To16() != nil && targetIP.To4() == nil {
				copy(aaaa[:], targetIP.To16())
			}
			res.Answers = []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeAAAA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AAAAResource{AAAA: aaaa},
				},
			}
		}
	}

	packed, err := res.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func (s *DNSServer) buildIPResponse(reqMsg dnsmessage.Message, q dnsmessage.Question, ip net.IP) []byte {
	res := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 reqMsg.Header.ID,
			Response:           true,
			Authoritative:      true,
			RecursionDesired:   reqMsg.Header.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		},
		Questions: []dnsmessage.Question{q},
	}

	if q.Type == dnsmessage.TypeA && ip.To4() != nil {
		var a [4]byte
		copy(a[:], ip.To4())
		res.Answers = []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  q.Name,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   300,
				},
				Body: &dnsmessage.AResource{A: a},
			},
		}
	}

	packed, err := res.Pack()
	if err != nil {
		return nil
	}
	return packed
}

// getSafeSearchTarget returns the VIP for search engines enforcing SafeSearch
func getSafeSearchTarget(domain string, qType dnsmessage.Type) (net.IP, bool) {
	if qType != dnsmessage.TypeA {
		return nil, false
	}
	d := strings.ToLower(domain)
	// Google
	if strings.HasPrefix(d, "www.google.") || d == "google.com" || strings.HasPrefix(d, "google.") {
		return net.ParseIP("216.239.38.120"), true // forcesafesearch.google.com
	}
	// YouTube
	if (d == "youtube.com" || strings.HasSuffix(d, ".youtube.com")) || d == "youtu.be" {
		return net.ParseIP("216.239.38.120"), true // restrict.youtube.com
	}
	// Bing
	if d == "bing.com" || strings.HasSuffix(d, ".bing.com") {
		return net.ParseIP("204.79.197.220"), true // strict.bing.com
	}
	// DuckDuckGo
	if d == "duckduckgo.com" || strings.HasSuffix(d, ".duckduckgo.com") {
		return net.ParseIP("52.149.246.39"), true // safe.duckduckgo.com
	}
	return nil, false
}
