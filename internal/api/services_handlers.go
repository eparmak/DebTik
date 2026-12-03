package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"debtik/internal/logging"
	"debtik/internal/system"
)

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	list := s.servicesMgr.ListServices()
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpdateService(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Port        int    `json:"port"`
		Disabled    bool   `json:"disabled"`
		Certificate string `json:"certificate"`
		Comment     string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.servicesMgr.SetService(name, req.Port, req.Disabled, req.Certificate); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	svc, _ := s.servicesMgr.GetService(name)
	writeJSON(w, http.StatusOK, svc)
}

func (s *Server) handleSetServiceState(w http.ResponseWriter, r *http.Request) {
	if s.servicesMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "services manager not configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.servicesMgr.SetServiceState(name, req.Disabled); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	svc, _ := s.servicesMgr.GetService(name)
	writeJSON(w, http.StatusOK, svc)
}

type structuredLogEntry struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Category string    `json:"category"`
	Package  string    `json:"package"`
	Level    string    `json:"level"`
	Topics   string    `json:"topics"`
	Message  string    `json:"message"`
}

func normalizeLogPackage(unit, ident, transport, msg string) string {
	raw := strings.TrimSpace(unit)
	if raw != "" {
		raw = strings.TrimSuffix(raw, ".service")
		raw = strings.TrimSuffix(raw, ".scope")
		raw = strings.TrimSuffix(raw, ".socket")
		raw = strings.TrimSuffix(raw, ".timer")
		if at := strings.Index(raw, "@"); at > 0 {
			raw = raw[:at]
		}
	}
	if raw == "" || strings.EqualFold(raw, "system") {
		raw = strings.TrimSpace(ident)
	}
	low := strings.ToLower(raw)
	lowMsg := strings.ToLower(msg)
	switch {
	case low == "bird2" || low == "bird" || low == "birdc" || strings.HasPrefix(lowMsg, "bird:"):
		return "bird"
	case low == "ulogd" || low == "ulogd2":
		return "ulogd2"
	case strings.HasPrefix(low, "wg-quick") || low == "wireguard":
		return "wireguard"
	case low == "charon" || strings.Contains(low, "strongswan") || low == "starter" || low == "ipsec":
		return "strongswan"
	case strings.Contains(low, "aerotun"):
		return "aerotun"
	case strings.Contains(low, "aerohub"):
		return "aerohub"
	case strings.Contains(low, "xl2tp"):
		return "xl2tpd"
	case low == "pppd" || strings.HasPrefix(low, "ppp"):
		return "pppd"
	case strings.Contains(low, "openvpn"):
		return "openvpn"
	case strings.Contains(low, "nordvpn") || strings.Contains(low, "nordlynx"):
		return "nordvpn"
	case low == "sshd" || low == "ssh":
		return "sshd"
	case strings.Contains(low, "dnsmasq"):
		return "dnsmasq"
	case strings.Contains(low, "keepalived"):
		return "keepalived"
	case strings.Contains(low, "lldpd"):
		return "lldpd"
	case strings.Contains(low, "nginx"):
		return "nginx"
	case strings.Contains(low, "caddy"):
		return "caddy"
	case strings.Contains(low, "certbot"):
		return "certbot"
	case strings.Contains(low, "debtik"):
		return "debtik"
	case strings.EqualFold(transport, "kernel") || low == "kernel":
		return "kernel"
	case raw != "":
		return strings.ToLower(raw)
	default:
		return "system"
	}
}

func classifyLogCategory(pkg, topics, msg string) string {
	p := strings.ToLower(pkg)
	t := strings.ToLower(topics)
	m := strings.ToLower(msg)

	// 1. Firewall & Packet Filters
	if p == "ulogd2" || p == "nftables" || p == "iptables" || p == "netfilter" || p == "conntrack" ||
		strings.Contains(t, "firewall") ||
		(strings.Contains(msg, "IN=") && strings.Contains(msg, "OUT=")) ||
		strings.Contains(m, "fw_") || strings.Contains(m, "nftables") || strings.Contains(m, "iptables") ||
		strings.Contains(m, "drop:") || strings.Contains(m, "reject:") {
		return "firewall"
	}

	// 2. Routing (BIRD, FRR, BGP, OSPF, RIP, BFD, Babel, EIGRP, RAdv)
	if p == "bird" || p == "bgpd" || p == "ospfd" || p == "ospf6d" || p == "ripd" ||
		p == "zebra" || p == "bfdd" || p == "babeld" || p == "eigrpd" || p == "frr" ||
		strings.Contains(t, "route") || strings.Contains(t, "routing") ||
		strings.Contains(m, "bgp") || strings.Contains(m, "ospf") || strings.Contains(m, "bfd") ||
		strings.Contains(m, "eigrp") || strings.Contains(m, "babel") || strings.Contains(m, "bird:") {
		return "routing"
	}

	// 3. VPN Tunnels (WireGuard, AeroTUN, AeroHUB, IPSec/strongSwan, L2TP, PPTP, OpenVPN, NordVPN)
	if p == "wireguard" || p == "wg-quick" || p == "aerotun" || p == "aerohub" ||
		p == "strongswan" || p == "xl2tpd" || p == "pptp" || p == "pppd" || p == "pppoe" ||
		p == "openvpn" || p == "nordvpn" || p == "nordlynx" ||
		strings.Contains(t, "vpn") || strings.Contains(m, "wireguard") ||
		strings.Contains(m, "aerotun") || strings.Contains(m, "aerohub") ||
		strings.Contains(m, "ike_sa") || strings.Contains(m, "ipsec") || strings.Contains(m, "xl2tpd") {
		return "vpn"
	}

	// 4. Authentication & Security
	if p == "sshd" || p == "sudo" || p == "su" || p == "login" || p == "systemd-logind" || p == "passwd" ||
		strings.Contains(t, "auth") || strings.Contains(m, "accepted password") ||
		strings.Contains(m, "accepted publickey") || strings.Contains(m, "failed password") ||
		strings.Contains(m, "invalid user") || strings.Contains(m, "authentication failure") ||
		(p != "cron" && strings.Contains(m, "session opened")) {
		return "auth"
	}

	// 5. Network (DHCP, DNS, Interfaces, VRRP, LLDP)
	if p == "dnsmasq" || p == "dhclient" || p == "isc-dhcp-server" || p == "kea-dhcp4" ||
		p == "systemd-resolved" || p == "unbound" || p == "named" || p == "bind9" ||
		p == "systemd-networkd" || p == "networkmanager" || p == "networking" ||
		p == "ifup" || p == "ifdown" || p == "lldpd" || p == "keepalived" ||
		strings.Contains(t, "dhcp") || strings.Contains(t, "dns") ||
		strings.Contains(t, "network") || strings.Contains(t, "interface") || strings.Contains(t, "vrrp") ||
		strings.Contains(m, "dhcpdiscover") || strings.Contains(m, "dhcpoffer") ||
		strings.Contains(m, "dhcprequest") || strings.Contains(m, "dhcpack") || strings.Contains(m, "dhcpnak") ||
		strings.Contains(m, "link is up") || strings.Contains(m, "link is down") ||
		strings.Contains(m, "gained carrier") || strings.Contains(m, "lost carrier") ||
		strings.Contains(m, "entered forwarding state") || strings.Contains(m, "entered disabled state") ||
		strings.Contains(m, "vrrp_instance") {
		return "network"
	}

	// 6. Kernel (non-firewall kernel messages)
	if p == "kernel" || strings.Contains(t, "kernel") {
		return "kernel"
	}

	// 7. Web & Proxy
	if p == "nginx" || p == "caddy" || p == "certbot" ||
		strings.Contains(t, "proxy") || strings.Contains(t, "cert") || strings.Contains(t, "ssl") {
		return "web-proxy"
	}

	// 8. System (debtik, systemd, cron, apt, dpkg, dbus, journald, updates)
	return "system"
}

func inferLogLevel(topics, msg string) string {
	t := strings.ToLower(topics)
	for _, lvl := range []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"} {
		if strings.Contains(t, lvl) {
			return lvl
		}
	}
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "fatal") || strings.Contains(m, "panic") || strings.Contains(m, "critical"):
		return "critical"
	case strings.Contains(m, "error") || strings.Contains(m, "failed") || strings.Contains(m, "denied"):
		return "error"
	case strings.Contains(m, "warn"):
		return "warning"
	default:
		return "info"
	}
}

func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if lVal, err := strconv.Atoi(lStr); err == nil && lVal > 0 {
			limit = lVal
		}
	}
	filter := r.URL.Query().Get("q")
	if filter == "" {
		filter = r.URL.Query().Get("filter")
	}
	if filter == "" {
		filter = r.URL.Query().Get("where")
	}
	if limit > 1000 {
		limit = 1000
	}

	categoryFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if categoryFilter == "" {
		categoryFilter = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("topic")))
	}
	if categoryFilter == "route" {
		categoryFilter = "routing"
	}
	packageFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("package")))
	if packageFilter == "" {
		packageFilter = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	}
	levelFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
	query := strings.ToLower(strings.TrimSpace(filter))
	since := strings.ToLower(r.URL.Query().Get("since"))
	sinceArg := map[string]string{"15m": "15 minutes ago", "1h": "1 hour ago", "6h": "6 hours ago", "24h": "24 hours ago", "7d": "7 days ago"}[since]
	if since == "" || since == "24h" {
		sinceArg = "24 hours ago"
	} else if since == "all" {
		sinceArg = ""
	} else if sinceArg == "" {
		writeError(w, http.StatusBadRequest, "invalid since value")
		return
	}

	var combined []structuredLogEntry
	logger := logging.GetLogger()
	for _, e := range logger.List(2000, "") {
		pkg := "debtik"
		cat := classifyLogCategory(pkg, e.Topics, e.Message)
		lvl := inferLogLevel(e.Topics, e.Message)
		combined = append(combined, structuredLogEntry{
			ID:       e.ID,
			Time:     e.Time,
			Category: cat,
			Package:  pkg,
			Level:    lvl,
			Topics:   cat + "," + pkg + "," + lvl,
			Message:  e.Message,
		})
	}

	// Pull the system journal as well as in-process events.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	args := []string{"-n", "2000", "--no-pager", "-o", "json", "--output-fields=MESSAGE,__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_TRANSPORT,PRIORITY"}
	if sinceArg != "" {
		args = append(args, "--since", sinceArg)
	}
	out, journalErr := exec.CommandContext(ctx, "journalctl", args...).Output()
	if journalErr != nil {
		writeError(w, http.StatusServiceUnavailable, "system journal unavailable: "+journalErr.Error())
		return
	}

	for _, line := range strings.Split(string(out), "\n") {
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		msg, _ := row["MESSAGE"].(string)
		if msg == "" {
			continue
		}
		unit, _ := row["_SYSTEMD_UNIT"].(string)
		ident, _ := row["SYSLOG_IDENTIFIER"].(string)
		transport, _ := row["_TRANSPORT"].(string)
		priority, _ := row["PRIORITY"].(string)

		pkg := normalizeLogPackage(unit, ident, transport, msg)
		cat := classifyLogCategory(pkg, "", msg)
		lvl := map[string]string{
			"0": "emergency", "1": "alert", "2": "critical", "3": "error",
			"4": "warning", "5": "notice", "6": "info", "7": "debug",
		}[priority]
		if lvl == "" {
			lvl = inferLogLevel("", msg)
		}

		stamp, _ := row["__REALTIME_TIMESTAMP"].(string)
		tm := time.Now()
		if us, e := strconv.ParseInt(stamp, 10, 64); e == nil {
			tm = time.UnixMicro(us)
		}
		combined = append(combined, structuredLogEntry{
			Time:     tm,
			Category: cat,
			Package:  pkg,
			Level:    lvl,
			Topics:   cat + "," + pkg + "," + lvl,
			Message:  msg,
		})
	}

	sort.SliceStable(combined, func(i, j int) bool { return combined[i].Time.After(combined[j].Time) })

	categoryCounts := map[string]int{
		"all":       0,
		"auth":      0,
		"system":    0,
		"routing":   0,
		"kernel":    0,
		"firewall":  0,
		"vpn":       0,
		"network":   0,
		"web-proxy": 0,
	}
	pkgSet := make(map[string]int)
	filtered := make([]structuredLogEntry, 0, min(limit, len(combined)))

	for _, entry := range combined {
		// Apply search/level/package filters before counting categories so tabs reflect matching items
		if query != "" && !strings.Contains(strings.ToLower(entry.Message+" "+entry.Topics+" "+entry.Package+" "+entry.Category), query) {
			continue
		}
		if levelFilter != "" && entry.Level != levelFilter {
			continue
		}
		if packageFilter != "" && entry.Package != packageFilter {
			continue
		}
		categoryCounts["all"]++
		categoryCounts[entry.Category]++
		pkgSet[entry.Package]++

		if categoryFilter != "" && categoryFilter != "all" && entry.Category != categoryFilter {
			continue
		}
		if len(filtered) < limit {
			entry.ID = int64(len(filtered) + 1)
			filtered = append(filtered, entry)
		}
	}

	packages := make([]string, 0, len(pkgSet))
	for p := range pkgSet {
		packages = append(packages, p)
	}
	sort.Strings(packages)

	writeJSON(w, http.StatusOK, map[string]any{
		"total":      len(filtered),
		"logs":       filtered,
		"categories": categoryCounts,
		"packages":   packages,
	})
}

func (s *Server) handleListDaemons(w http.ResponseWriter, r *http.Request) {
	services, summary, err := system.GetDaemonServices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"services": services,
		"summary":  summary,
	})
}

func (s *Server) handleControlDaemon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Action string `json:"action"` // "start", "stop", "restart"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := system.ControlDaemonService(id, req.Action); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"id":      id,
		"action":  req.Action,
		"message": fmt.Sprintf("Service %s %sed successfully", id, req.Action),
	})
}

func (s *Server) handleBulkControlDaemons(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // "start_all", "stop_all", "restart_all"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	res, err := system.ControlAllDaemonServices(req.Action)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
