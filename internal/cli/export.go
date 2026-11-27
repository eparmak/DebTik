package cli

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	release "debtik"
	"debtik/internal/auth"
)

func (e *Executor) handleExport(parts []string, section string, user *auth.PublicUser) string {
	_, params := parseArgs(parts)
	filename := params["file"]
	if filename == "" && len(parts) > 0 && !strings.Contains(parts[0], "=") {
		filename = parts[0]
	}

	var bld strings.Builder
	bld.WriteString(fmt.Sprintf("# %s by DebTik %s\n", time.Now().Format("2006-01-02 15:04:05"), release.Version()))
	bld.WriteString("# model = DebTik Router\n#\n")

	sec := strings.ToLower(strings.TrimSpace(section))
	switch sec {
	case "interface", "interfaces":
		e.exportInterfaces(&bld)
	case "ppp":
		e.exportPPP(&bld)
	case "ip address", "address":
		e.exportIPAddress(&bld)
	case "ip route", "route":
		e.exportIPRoute(&bld)
	case "ip firewall", "firewall":
		e.exportIPFirewall(&bld)
	case "ip dhcp-server", "ip dhcp-client", "dhcp":
		e.exportIPDHCP(&bld)
	case "ip dns", "dns":
		e.exportIPDNS(&bld)
	case "ip sdwan", "sdwan", "sd-wan":
		e.exportIPSDWAN(&bld)
	case "ip service", "service", "services":
		e.exportIPServices(&bld)
	case "ip":
		e.exportIPAddress(&bld)
		e.exportIPDHCP(&bld)
		e.exportIPDNS(&bld)
		e.exportIPRoute(&bld)
		e.exportIPFirewall(&bld)
		e.exportIPSDWAN(&bld)
		e.exportIPServices(&bld)
	case "routing":
		e.exportRouting(&bld)
	case "user", "users":
		e.exportUsers(&bld)
	default:
		// Full Export
		e.exportInterfaces(&bld)
		e.exportPPP(&bld)
		e.exportIPAddress(&bld)
		e.exportIPDHCP(&bld)
		e.exportIPDNS(&bld)
		e.exportIPRoute(&bld)
		e.exportIPFirewall(&bld)
		e.exportIPSDWAN(&bld)
		e.exportIPServices(&bld)
		e.exportRouting(&bld)
		e.exportUsers(&bld)
	}

	content := bld.String()

	if filename != "" {
		if user != nil && user.Role == auth.RoleRead {
			return ColorRed + "Permission denied: viewer cannot write export files\n" + ColorReset
		}
		targetPath := filename
		if !filepath.IsAbs(targetPath) {
			_ = os.MkdirAll("/var/lib/debtik/backups", 0755)
			targetPath = filepath.Join("/var/lib/debtik/backups", targetPath)
		}
		if !strings.HasSuffix(targetPath, ".rsc") && !strings.Contains(filepath.Base(targetPath), ".") {
			targetPath += ".rsc"
		}
		if err := os.WriteFile(targetPath, []byte(content), 0640); err != nil {
			return ColorRed + fmt.Sprintf("Error writing export file: %v\n", err) + ColorReset
		}
		return ColorGreen + fmt.Sprintf("Configuration exported to %s\n", targetPath) + ColorReset
	}

	return content
}

func (e *Executor) handleImport(parts []string, user *auth.PublicUser) string {
	if user != nil && user.Role == auth.RoleRead {
		return ColorRed + "Permission denied: viewer cannot import configuration\n" + ColorReset
	}
	_, params := parseArgs(parts)
	filename := params["file"]
	if filename == "" && len(parts) > 0 && !strings.Contains(parts[0], "=") {
		filename = parts[0]
	}
	if filename == "" {
		return ColorRed + "Usage: /import <filename> or /import file=<filename>\n" + ColorReset
	}

	targetPath := filename
	if !filepath.IsAbs(targetPath) {
		candidates := []string{
			targetPath,
			targetPath + ".rsc",
			filepath.Join("/var/lib/debtik/backups", targetPath),
			filepath.Join("/var/lib/debtik/backups", targetPath+".rsc"),
			filepath.Join("/etc/debtik", targetPath),
		}
		found := false
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				targetPath = c
				found = true
				break
			}
		}
		if !found {
			return ColorRed + fmt.Sprintf("Import file not found: %s\n", filename) + ColorReset
		}
	}

	file, err := os.Open(targetPath)
	if err != nil {
		return ColorRed + fmt.Sprintf("Error opening file: %v\n", err) + ColorReset
	}
	defer file.Close()

	var outputLines []string
	outputLines = append(outputLines, fmt.Sprintf("Opening script file %s ...", filepath.Base(targetPath)))

	scanner := bufio.NewScanner(file)
	executedCount := 0
	errorCount := 0
	currentSection := ""

	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}

		fullCmd := raw
		if strings.HasPrefix(raw, "/") {
			// Section header or full command
			parts := strings.Fields(raw)
			if len(parts) > 0 && !hasActionVerb(parts) {
				currentSection = raw
				continue
			}
			currentSection = ""
		} else if currentSection != "" && !strings.HasPrefix(raw, "/") {
			fullCmd = currentSection + " " + raw
		}

		out, _ := e.Execute(fullCmd, user)
		if strings.Contains(strings.ToLower(out), "error") || strings.Contains(out, "\033[31m") {
			outputLines = append(outputLines, fmt.Sprintf("Error in line %q: %s", fullCmd, strings.TrimSpace(out)))
			errorCount++
		} else {
			executedCount++
		}
	}

	if errorCount > 0 {
		outputLines = append(outputLines, fmt.Sprintf("Script finished with %d commands executed and %d errors.", executedCount, errorCount))
	} else {
		outputLines = append(outputLines, fmt.Sprintf("Script file loaded and executed successfully (%d commands executed).", executedCount))
	}

	return strings.Join(outputLines, "\n") + "\n"
}

func hasActionVerb(parts []string) bool {
	verbs := map[string]bool{
		"add": true, "set": true, "remove": true, "enable": true, "disable": true,
	}
	for _, p := range parts {
		if verbs[strings.ToLower(p)] {
			return true
		}
	}
	return false
}

func quoteParamVal(v string) string {
	if v == "" {
		return `""`
	}
	if strings.ContainsAny(v, " \t\n\"=") {
		return fmt.Sprintf(`"%s"`, strings.ReplaceAll(v, `"`, `\"`))
	}
	return v
}

func quoteStrParam(key, v string) string {
	if v == "" {
		return ""
	}
	return fmt.Sprintf(" %s=%s", key, quoteParamVal(v))
}

func quoteIntParam(key string, v int) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf(" %s=%d", key, v)
}

func quoteBoolParam(key string, v bool) string {
	if v {
		return fmt.Sprintf(" %s=yes", key)
	}
	return ""
}

func boolYesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// ----------------- Export Sections -----------------

func (e *Executor) exportInterfaces(bld *strings.Builder) {
	// 1. Bridges
	if e.bridgeMgr != nil {
		bridges := e.bridgeMgr.ListBridges()
		if len(bridges) > 0 {
			bld.WriteString("\n/interface bridge\n")
			for _, b := range bridges {
				bld.WriteString(fmt.Sprintf("add name=%s%s%s\n",
					quoteParamVal(b.Name),
					quoteBoolParam("disabled", b.Disabled),
					quoteStrParam("comment", b.Comment)))
			}
		}
		ports := e.bridgeMgr.ListPorts()
		if len(ports) > 0 {
			bld.WriteString("\n/interface bridge port\n")
			for _, p := range ports {
				pvidStr := ""
				if p.PVID > 0 {
					pvidStr = fmt.Sprintf(" pvid=%d", p.PVID)
				}
				bld.WriteString(fmt.Sprintf("add bridge=%s interface=%s%s%s\n",
					quoteParamVal(p.Bridge),
					quoteParamVal(p.Interface),
					pvidStr,
					quoteBoolParam("disabled", p.Disabled)))
			}
		}
	}

	// 2. VLANs
	if e.netMgr != nil {
		vlans, err := e.netMgr.ListVLANs()
		if err == nil && len(vlans) > 0 {
			bld.WriteString("\n/interface vlan\n")
			for _, v := range vlans {
				bld.WriteString(fmt.Sprintf("add name=%s interface=%s vlan-id=%d%s\n",
					quoteParamVal(v.Name),
					quoteParamVal(v.ParentName),
					v.VlanID,
					quoteIntParam("mtu", v.MTU)))
			}
		}
	}

	// 3. WireGuard
	if e.vpnMgr != nil && e.vpnMgr.WireGuard != nil {
		ifaces := e.vpnMgr.WireGuard.ListInterfaces()
		if len(ifaces) > 0 {
			bld.WriteString("\n/interface wireguard\n")
			for _, wg := range ifaces {
				bld.WriteString(fmt.Sprintf("add name=%s listen-port=%d%s%s%s\n",
					quoteParamVal(wg.Name),
					wg.ListenPort,
					quoteStrParam("private-key", wg.PrivateKey),
					quoteStrParam("comment", wg.Comment),
					quoteBoolParam("disabled", wg.Disabled)))
			}
			bld.WriteString("\n/interface wireguard peers\n")
			for _, wg := range ifaces {
				for _, p := range e.vpnMgr.WireGuard.ListPeers(wg.Name) {
					bld.WriteString(fmt.Sprintf("add interface=%s public-key=%s%s%s%s%s%s%s%s\n",
						quoteParamVal(wg.Name),
						quoteParamVal(p.PublicKey),
						quoteStrParam("endpoint-address", p.EndpointAddress),
						quoteIntParam("endpoint-port", p.EndpointPort),
						quoteBoolParam("responder", p.Responder),
						quoteStrParam("allowed-address", strings.Join(p.AllowedIPs, ",")),
						quoteStrParam("preshared-key", p.PresharedKey),
						quoteStrParam("comment", p.Comment),
						quoteBoolParam("disabled", p.Disabled)))
				}
			}
		}
	}

	// 3b. NordVPN (NordLynx)
	if e.vpnMgr != nil && e.vpnMgr.NordVPN != nil {
		accs := e.vpnMgr.NordVPN.ListAccounts()
		if len(accs) > 0 {
			bld.WriteString("\n/interface nordvpn account\n")
			for _, a := range accs {
				bld.WriteString(fmt.Sprintf("add name=%s%s%s%s\n",
					quoteParamVal(a.Name),
					quoteStrParam("token", a.AccessToken),
					quoteStrParam("private-key", a.PrivateKey),
					quoteStrParam("comment", a.Comment)))
			}
		}
		tunnels := e.vpnMgr.NordVPN.ListTunnels()
		if len(tunnels) > 0 {
			bld.WriteString("\n/interface nordvpn\n")
			for _, t := range tunnels {
				bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
					quoteParamVal(t.Name),
					quoteStrParam("account", t.AccountID),
					quoteStrParam("country", t.Country),
					quoteStrParam("city", t.City),
					quoteStrParam("group", t.Group),
					quoteStrParam("routing-mode", t.RoutingMode),
					quoteIntParam("table", t.TableID),
					quoteStrParam("src-address", strings.Join(t.SourceSubnets, ",")),
					quoteStrParam("bypass", strings.Join(t.BypassSubnets, ",")),
					quoteBoolParam("kill-switch", t.KillSwitch),
					quoteBoolParam("nord-dns", t.UseNordDNS),
					quoteBoolParam("auto-failover", t.AutoFailover),
					quoteStrParam("comment", t.Comment),
					quoteBoolParam("disabled", t.Disabled)))
			}
		}
	}

	// 4. VXLAN
	if e.vpnMgr != nil && e.vpnMgr.VXLAN != nil {
		vxlans := e.vpnMgr.VXLAN.List()
		if len(vxlans) > 0 {
			bld.WriteString("\n/interface vxlan\n")
			for _, vx := range vxlans {
				bld.WriteString(fmt.Sprintf("add name=%s vni=%d port=%d%s%s%s%s\n",
					quoteParamVal(vx.Name),
					vx.VNI,
					vx.Port,
					quoteIntParam("mtu", vx.MTU),
					quoteStrParam("mac-address", vx.MACAddress),
					quoteStrParam("comment", vx.Comment),
					quoteBoolParam("disabled", vx.Disabled)))
				for _, vt := range e.vpnMgr.VXLAN.ListVteps(vx.Name) {
					bld.WriteString(fmt.Sprintf("/interface vxlan vteps add interface=%s remote-ip=%s%s%s\n",
						quoteParamVal(vx.Name),
						quoteParamVal(vt.RemoteIP),
						quoteIntParam("port", vt.Port),
						quoteStrParam("comment", vt.Comment)))
				}
			}
		}
	}

	// 5. EoIP
	if e.vpnMgr != nil && e.vpnMgr.EoIP != nil {
		eoips := e.vpnMgr.EoIP.List()
		if len(eoips) > 0 {
			bld.WriteString("\n/interface eoip\n")
			for _, eo := range eoips {
				bld.WriteString(fmt.Sprintf("add name=%s tunnel-id=%d remote-address=%s%s%s\n",
					quoteParamVal(eo.Name),
					eo.TunnelID,
					quoteParamVal(eo.RemoteAddress),
					quoteStrParam("comment", eo.Comment),
					quoteBoolParam("disabled", eo.Disabled)))
			}
		}
	}

	// 6. AeroTUN
	if e.vpnMgr != nil && e.vpnMgr.AeroTUN != nil {
		aeros := e.vpnMgr.AeroTUN.List()
		if len(aeros) > 0 {
			bld.WriteString("\n/interface aerotun\n")
			for _, at := range aeros {
				bld.WriteString(fmt.Sprintf("add name=%s mode=%s listen-port=%d remote-endpoint=%s local-address=%s peer-address=%s psk=%s%s%s%s\n",
					quoteParamVal(at.Name),
					quoteParamVal(at.Mode),
					at.ListenPort,
					quoteParamVal(at.RemoteEndpoint),
					quoteParamVal(at.LocalAddress),
					quoteParamVal(at.PeerAddress),
					quoteParamVal(at.PSK),
					quoteBoolParam("compression", at.Compression),
					quoteStrParam("comment", at.Comment),
					quoteBoolParam("disabled", at.Disabled)))
			}
		}
	}

	// 7. VRRP
	if e.vrrpMgr != nil {
		vrrps := e.vrrpMgr.List()
		if len(vrrps) > 0 {
			bld.WriteString("\n/interface vrrp\n")
			for _, vr := range vrrps {
				bld.WriteString(fmt.Sprintf("add name=%s interface=%s vrid=%d priority=%d%s%s%s\n",
					quoteParamVal(vr.Name),
					quoteParamVal(vr.Interface),
					vr.VRID,
					vr.Priority,
					quoteStrParam("virtual-ips", strings.Join(vr.VirtualIPs, ",")),
					quoteStrParam("comment", vr.Comment),
					quoteBoolParam("disabled", vr.Disabled)))
			}
		}
	}

	// 8. PPPoE Client
	if e.vpnMgr != nil && e.vpnMgr.PPPoE != nil {
		pppoes := e.vpnMgr.PPPoE.List()
		if len(pppoes) > 0 {
			bld.WriteString("\n/interface pppoe-client\n")
			for _, pp := range pppoes {
				bld.WriteString(fmt.Sprintf("add name=%s interface=%s user=%s password=%s%s%s\n",
					quoteParamVal(pp.Name),
					quoteParamVal(pp.Interface),
					quoteParamVal(pp.Username),
					quoteParamVal(pp.Password),
					quoteBoolParam("default-route", pp.DefaultRoute),
					quoteBoolParam("disabled", pp.Disabled)))
			}
		}
	}
}

func (e *Executor) exportPPP(bld *strings.Builder) {
	if e.vpnMgr == nil || e.vpnMgr.PPPServer == nil {
		return
	}
	profiles := e.vpnMgr.PPPServer.ListProfiles()
	hasProfiles := false
	for _, p := range profiles {
		if p.Name != "default" && p.Name != "default-encryption" {
			hasProfiles = true
			break
		}
	}
	if hasProfiles {
		bld.WriteString("\n/ppp profile\n")
		for _, p := range profiles {
			if p.Name == "default" || p.Name == "default-encryption" {
				continue
			}
			bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s%s\n",
				quoteParamVal(p.Name),
				quoteStrParam("local-address", p.LocalAddress),
				quoteStrParam("remote-address", p.RemoteAddress),
				quoteStrParam("dns-server", p.DNSServers),
				quoteBoolParam("only-one", p.OnlyOne),
				quoteStrParam("comment", p.Comment)))
		}
	}

	secrets := e.vpnMgr.PPPServer.ListSecrets()
	if len(secrets) > 0 {
		bld.WriteString("\n/ppp secret\n")
		for _, s := range secrets {
			bld.WriteString(fmt.Sprintf("add name=%s password=%s profile=%s%s%s%s%s\n",
				quoteParamVal(s.Name),
				quoteParamVal(s.Password),
				quoteParamVal(s.Profile),
				quoteStrParam("service", s.Service),
				quoteStrParam("local-address", s.LocalAddress),
				quoteStrParam("remote-address", s.RemoteAddress),
				quoteBoolParam("disabled", s.Disabled)))
		}
	}
}

func (e *Executor) exportIPAddress(bld *strings.Builder) {
	if e.netMgr == nil {
		return
	}
	ifaces, err := e.netMgr.ListInterfaces()
	if err != nil || len(ifaces) == 0 {
		return
	}

	dhcpIfaces := make(map[string]bool)
	if e.dhcpMgr != nil {
		for _, c := range e.dhcpMgr.ListClients() {
			if c.Enabled {
				dhcpIfaces[c.Interface] = true
			}
		}
	}

	var addrs []string
	for _, iface := range ifaces {
		if iface.Name == "lo" || dhcpIfaces[iface.Name] {
			continue
		}
		for _, cidr := range append(iface.IPv4, iface.IPv6...) {
			if strings.HasPrefix(cidr, "127.") || strings.HasPrefix(cidr, "fe80:") || cidr == "::1/128" {
				continue
			}
			addrs = append(addrs, fmt.Sprintf("add address=%s interface=%s", quoteParamVal(cidr), quoteParamVal(iface.Name)))
		}
	}
	if len(addrs) > 0 {
		bld.WriteString("\n/ip address\n")
		for _, a := range addrs {
			bld.WriteString(a + "\n")
		}
	}
}

func (e *Executor) exportIPDHCP(bld *strings.Builder) {
	if e.dhcpMgr != nil {
		clients := e.dhcpMgr.ListClients()
		if len(clients) > 0 {
			bld.WriteString("\n/ip dhcp-client\n")
			for _, c := range clients {
				bld.WriteString(fmt.Sprintf("add interface=%s%s%s\n",
					quoteParamVal(c.Interface),
					quoteBoolParam("use-peer-dns", c.UsePeerDNS),
					quoteBoolParam("disabled", !c.Enabled)))
			}
		}
	}

	if e.dhcpServMgr != nil {
		servers := e.dhcpServMgr.ListServers()
		if len(servers) > 0 {
			bld.WriteString("\n/ip dhcp-server\n")
			for _, s := range servers {
				bld.WriteString(fmt.Sprintf("add name=%s interface=%s%s%s%s\n",
					quoteParamVal(s.Name),
					quoteParamVal(s.Interface),
					quoteStrParam("address-pool", s.AddressPool),
					quoteStrParam("lease-time", s.LeaseTime),
					quoteBoolParam("disabled", s.Disabled)))
			}
		}
		nets := e.dhcpServMgr.ListNetworks()
		if len(nets) > 0 {
			bld.WriteString("\n/ip dhcp-server network\n")
			for _, n := range nets {
				bld.WriteString(fmt.Sprintf("add address=%s%s%s%s\n",
					quoteParamVal(n.Address),
					quoteStrParam("gateway", n.Gateway),
					quoteStrParam("dns-server", strings.Join(n.DNSServers, ",")),
					quoteStrParam("domain", n.Domain)))
			}
		}
		leases := e.dhcpServMgr.ListLeases()
		hasStatic := false
		for _, l := range leases {
			if !l.Dynamic {
				hasStatic = true
				break
			}
		}
		if hasStatic {
			bld.WriteString("\n/ip dhcp-server lease\n")
			for _, l := range leases {
				if !l.Dynamic {
					bld.WriteString(fmt.Sprintf("add address=%s mac-address=%s%s%s%s\n",
						quoteParamVal(l.Address),
						quoteParamVal(l.MACAddress),
						quoteStrParam("server", l.Server),
						quoteStrParam("comment", l.Comment),
						quoteBoolParam("disabled", l.Disabled)))
				}
			}
		}
	}
}

func (e *Executor) exportIPDNS(bld *strings.Builder) {
	if e.dnsMgr == nil {
		return
	}
	settings := e.dnsMgr.GetSettings()
	if len(settings.Servers) > 0 || settings.AllowRemoteRequests {
		bld.WriteString("\n/ip dns\n")
		bld.WriteString(fmt.Sprintf("set servers=%s allow-remote-requests=%s\n",
			quoteParamVal(strings.Join(settings.Servers, ",")),
			boolYesNo(settings.AllowRemoteRequests)))
	}
	records := e.dnsMgr.ListStaticRecords()
	if len(records) > 0 {
		bld.WriteString("\n/ip dns static\n")
		for _, r := range records {
			bld.WriteString(fmt.Sprintf("add name=%s address=%s%s\n",
				quoteParamVal(r.Name),
				quoteParamVal(r.Address),
				quoteIntParam("ttl", r.TTL)))
		}
	}
}

func (e *Executor) exportIPRoute(bld *strings.Builder) {
	if e.routingMgr == nil {
		return
	}
	tables := e.routingMgr.ListTables()
	var customTables []string
	for _, t := range tables {
		if t.Name != "main" && t.Name != "local" && t.Name != "default" {
			customTables = append(customTables, fmt.Sprintf("add name=%s%s", quoteParamVal(t.Name), quoteStrParam("comment", t.Comment)))
		}
	}
	if len(customTables) > 0 {
		bld.WriteString("\n/ip route table\n")
		for _, ct := range customTables {
			bld.WriteString(ct + "\n")
		}
	}

	rules := e.routingMgr.ListPolicyRules()
	var userRules []string
	for _, pr := range rules {
		if pr.IsSystem || pr.IsDefault {
			continue
		}
		userRules = append(userRules, fmt.Sprintf("add priority=%d%s%s%s%s%s%s",
			pr.Priority,
			quoteStrParam("src-address", pr.SrcAddress),
			quoteStrParam("dst-address", pr.DstAddress),
			quoteStrParam("routing-mark", pr.RoutingMark),
			quoteStrParam("table", pr.Table),
			quoteStrParam("action", pr.Action),
			quoteStrParam("comment", pr.Comment)))
	}
	if len(userRules) > 0 {
		bld.WriteString("\n/ip route rule\n")
		for _, ur := range userRules {
			bld.WriteString(ur + "\n")
		}
	}

	routes := e.routingMgr.ListRoutes()
	var staticRoutes []string
	for _, r := range routes {
		if !r.Static {
			continue
		}
		gw := r.Gateway
		if gw == "" {
			gw = r.Interface
		}
		tbl := ""
		if r.RoutingTable != "" && r.RoutingTable != "main" {
			tbl = quoteStrParam("routing-table", r.RoutingTable)
		}
		staticRoutes = append(staticRoutes, fmt.Sprintf("add dst-address=%s gateway=%s%s%s%s%s",
			quoteParamVal(r.DstAddress),
			quoteParamVal(gw),
			tbl,
			quoteIntParam("distance", r.Distance),
			quoteStrParam("comment", r.Comment),
			quoteBoolParam("disabled", r.Disabled)))
	}
	if len(staticRoutes) > 0 {
		bld.WriteString("\n/ip route\n")
		for _, sr := range staticRoutes {
			bld.WriteString(sr + "\n")
		}
	}
}

func (e *Executor) exportIPFirewall(bld *strings.Builder) {
	if e.fwMgr == nil {
		return
	}
	addrLists := e.fwMgr.ListAddressLists()
	var staticLists []string
	for _, al := range addrLists {
		if al.Dynamic {
			continue
		}
		staticLists = append(staticLists, fmt.Sprintf("add list=%s address=%s%s%s",
			quoteParamVal(al.Name),
			quoteParamVal(al.Address),
			quoteStrParam("comment", al.Comment),
			quoteBoolParam("disabled", al.Disabled)))
	}
	if len(staticLists) > 0 {
		bld.WriteString("\n/ip firewall address-list\n")
		for _, l := range staticLists {
			bld.WriteString(l + "\n")
		}
	}

	filters := e.fwMgr.ListFilterRules()
	if len(filters) > 0 {
		bld.WriteString("\n/ip firewall filter\n")
		for _, f := range filters {
			connState := ""
			if len(f.ConnectionState) > 0 {
				connState = quoteStrParam("connection-state", strings.Join(f.ConnectionState, ","))
			}
			bld.WriteString(fmt.Sprintf("add chain=%s action=%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
				quoteParamVal(f.Chain),
				quoteParamVal(f.Action),
				quoteStrParam("protocol", f.Protocol),
				quoteStrParam("src-address", f.SrcAddress),
				quoteStrParam("dst-address", f.DstAddress),
				quoteStrParam("src-port", f.SrcPort),
				quoteStrParam("dst-port", f.DstPort),
				quoteStrParam("in-interface", f.InInterface),
				quoteStrParam("out-interface", f.OutInterface),
				connState,
				quoteStrParam("src-address-list", f.SrcAddressList),
				quoteStrParam("dst-address-list", f.DstAddressList),
				quoteStrParam("jump-target", f.JumpTarget),
				quoteStrParam("reject-with", f.RejectWith),
				quoteStrParam("comment", f.Comment),
				quoteBoolParam("disabled", f.Disabled)))
		}
	}

	nats := e.fwMgr.ListNATRules()
	if len(nats) > 0 {
		bld.WriteString("\n/ip firewall nat\n")
		for _, n := range nats {
			bld.WriteString(fmt.Sprintf("add chain=%s action=%s%s%s%s%s%s%s%s%s%s%s%s\n",
				quoteParamVal(n.Chain),
				quoteParamVal(n.Action),
				quoteStrParam("protocol", n.Protocol),
				quoteStrParam("src-address", n.SrcAddress),
				quoteStrParam("dst-address", n.DstAddress),
				quoteStrParam("src-port", n.SrcPort),
				quoteStrParam("dst-port", n.DstPort),
				quoteStrParam("in-interface", n.InInterface),
				quoteStrParam("out-interface", n.OutInterface),
				quoteStrParam("to-addresses", n.ToAddresses),
				quoteStrParam("to-ports", n.ToPorts),
				quoteStrParam("comment", n.Comment),
				quoteBoolParam("disabled", n.Disabled)))
		}
	}

	mangles := e.fwMgr.ListMangleRules()
	if len(mangles) > 0 {
		bld.WriteString("\n/ip firewall mangle\n")
		for _, m := range mangles {
			bld.WriteString(fmt.Sprintf("add chain=%s action=%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
				quoteParamVal(m.Chain),
				quoteParamVal(m.Action),
				quoteStrParam("protocol", m.Protocol),
				quoteStrParam("src-address", m.SrcAddress),
				quoteStrParam("dst-address", m.DstAddress),
				quoteStrParam("src-port", m.SrcPort),
				quoteStrParam("dst-port", m.DstPort),
				quoteStrParam("in-interface", m.InInterface),
				quoteStrParam("out-interface", m.OutInterface),
				quoteStrParam("new-routing-mark", m.NewRoutingMark),
				quoteStrParam("new-packet-mark", m.NewPacketMark),
				quoteStrParam("new-connection-mark", m.NewConnectionMark),
				quoteBoolParam("passthrough", m.Passthrough),
				quoteStrParam("comment", m.Comment),
				quoteBoolParam("disabled", m.Disabled)))
		}
	}
}

func (e *Executor) exportIPSDWAN(bld *strings.Builder) {
	if e.sdwanMgr == nil {
		return
	}
	groups := e.sdwanMgr.List()
	if len(groups) > 0 {
		bld.WriteString("\n/ip sdwan\n")
		for _, g := range groups {
			bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s%s\n",
				quoteParamVal(g.Name),
				quoteStrParam("mode", string(g.Mode)),
				quoteBoolParam("auto-nat", g.AutoNAT),
				quoteIntParam("probe-interval", g.ProbeInterval),
				quoteStrParam("comment", g.Comment),
				quoteBoolParam("disabled", g.Disabled)))
			for _, m := range g.Members {
				bld.WriteString(fmt.Sprintf("/ip sdwan member add group=%s interface=%s%s%s%s%s%s%s\n",
					quoteParamVal(g.Name),
					quoteParamVal(m.Interface),
					quoteStrParam("gateway", m.Gateway),
					quoteIntParam("weight", m.Weight),
					quoteIntParam("priority", m.Priority),
					quoteStrParam("target-probe", m.TargetProbe),
					quoteStrParam("comment", m.Comment),
					quoteBoolParam("disabled", m.Disabled)))
			}
		}
	}
}

func (e *Executor) exportIPServices(bld *strings.Builder) {
	if e.servicesMgr == nil {
		return
	}
	svcs := e.servicesMgr.ListServices()
	if len(svcs) > 0 {
		bld.WriteString("\n/ip service\n")
		for _, s := range svcs {
			bld.WriteString(fmt.Sprintf("set %s%s%s%s\n",
				quoteParamVal(s.Name),
				quoteIntParam("port", s.Port),
				quoteBoolParam("disabled", s.Disabled),
				quoteStrParam("certificate", s.Certificate)))
		}
	}
}

func (e *Executor) exportRouting(bld *strings.Builder) {
	if e.dynRoutingMgr == nil {
		return
	}
	// BGP
	bgp := e.dynRoutingMgr.GetBGPInstance()
	if bgp.AS > 0 {
		bld.WriteString("\n/routing bgp instance\n")
		bld.WriteString(fmt.Sprintf("set as=%d%s%s%s%s\n",
			bgp.AS,
			quoteStrParam("router-id", bgp.RouterID),
			quoteBoolParam("redistribute-connected", bgp.RedistributeConnected),
			quoteBoolParam("redistribute-static", bgp.RedistributeStatic),
			quoteBoolParam("redistribute-ospf", bgp.RedistributeOSPF)))
	}
	peers := e.dynRoutingMgr.ListBGPPeers()
	if len(peers) > 0 {
		bld.WriteString("\n/routing bgp peer\n")
		for _, p := range peers {
			bld.WriteString(fmt.Sprintf("add name=%s remote-as=%d remote-address=%s%s%s%s%s%s%s%s\n",
				quoteParamVal(p.Name),
				p.RemoteAS,
				quoteParamVal(p.RemoteAddress),
				quoteIntParam("local-as", int(p.LocalAS)),
				quoteStrParam("local-address", p.LocalAddress),
				quoteBoolParam("multihop", p.Multihop),
				quoteBoolParam("use-bfd", p.UseBFD),
				quoteStrParam("in-filter", p.InFilter),
				quoteStrParam("out-filter", p.OutFilter),
				quoteBoolParam("disabled", p.Disabled)))
		}
	}
	nets := e.dynRoutingMgr.ListBGPNetworks()
	if len(nets) > 0 {
		bld.WriteString("\n/routing bgp network\n")
		for _, n := range nets {
			bld.WriteString(fmt.Sprintf("add network=%s%s\n",
				quoteParamVal(n.Network),
				quoteStrParam("comment", n.Comment)))
		}
	}

	// OSPF
	ospfs := e.dynRoutingMgr.ListOSPFInstances()
	if len(ospfs) > 0 {
		bld.WriteString("\n/routing ospf instance\n")
		for _, o := range ospfs {
			bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s%s%s\n",
				quoteParamVal(o.Name),
				quoteStrParam("router-id", o.RouterID),
				quoteIntParam("version", o.Version),
				quoteBoolParam("redistribute-connected", o.RedistributeConnected),
				quoteBoolParam("redistribute-static", o.RedistributeStatic),
				quoteBoolParam("redistribute-bgp", o.RedistributeBGP),
				quoteBoolParam("disabled", o.Disabled)))
		}
		areas := e.dynRoutingMgr.ListOSPFAreas()
		if len(areas) > 0 {
			bld.WriteString("\n/routing ospf area\n")
			for _, a := range areas {
				bld.WriteString(fmt.Sprintf("add name=%s area-id=%s instance=%s%s%s\n",
					quoteParamVal(a.Name),
					quoteParamVal(a.AreaID),
					quoteParamVal(a.Instance),
					quoteStrParam("type", a.AreaType),
					quoteBoolParam("disabled", a.Disabled)))
			}
		}
		ifaces := e.dynRoutingMgr.ListOSPFInterfaces()
		if len(ifaces) > 0 {
			bld.WriteString("\n/routing ospf interface\n")
			for _, ifc := range ifaces {
				bld.WriteString(fmt.Sprintf("add interface=%s area=%s%s%s%s%s\n",
					quoteParamVal(ifc.Interface),
					quoteParamVal(ifc.Area),
					quoteIntParam("cost", ifc.Cost),
					quoteIntParam("priority", ifc.Priority),
					quoteBoolParam("passive", ifc.Passive),
					quoteBoolParam("disabled", ifc.Disabled)))
			}
		}
	}

	// RIP
	rips := e.dynRoutingMgr.ListRIPInstances()
	if len(rips) > 0 {
		bld.WriteString("\n/routing rip instance\n")
		for _, r := range rips {
			bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s\n",
				quoteParamVal(r.Name),
				quoteIntParam("version", r.Version),
				quoteBoolParam("redistribute-connected", r.RedistributeConnected),
				quoteBoolParam("redistribute-static", r.RedistributeStatic),
				quoteBoolParam("disabled", r.Disabled)))
		}
		ripIfaces := e.dynRoutingMgr.ListRIPInterfaces()
		if len(ripIfaces) > 0 {
			bld.WriteString("\n/routing rip interface\n")
			for _, ri := range ripIfaces {
				bld.WriteString(fmt.Sprintf("add interface=%s instance=%s%s%s\n",
					quoteParamVal(ri.Interface),
					quoteParamVal(ri.Instance),
					quoteIntParam("metric", ri.Metric),
					quoteBoolParam("passive", ri.Passive)))
			}
		}
	}

	// BFD
	bfd := e.dynRoutingMgr.GetBFDInstance()
	if bfd.Enabled {
		bld.WriteString("\n/routing bfd instance\n")
		bld.WriteString("set enabled=yes\n")
	}
	bfdIfaces := e.dynRoutingMgr.ListBFDInterfaces()
	if len(bfdIfaces) > 0 {
		bld.WriteString("\n/routing bfd interface\n")
		for _, bi := range bfdIfaces {
			bld.WriteString(fmt.Sprintf("add interface=%s%s%s%s%s%s\n",
				quoteParamVal(bi.Interface),
				quoteIntParam("min-rx", bi.MinRxInterval),
				quoteIntParam("min-tx", bi.MinTxInterval),
				quoteIntParam("multiplier", bi.Multiplier),
				quoteBoolParam("passive", bi.Passive),
				quoteStrParam("comment", bi.Comment)))
		}
	}

	// Babel
	babels := e.dynRoutingMgr.ListBabelInstances()
	if len(babels) > 0 {
		bld.WriteString("\n/routing babel instance\n")
		for _, b := range babels {
			bld.WriteString(fmt.Sprintf("add name=%s%s%s%s%s\n",
				quoteParamVal(b.Name),
				quoteStrParam("router-id", b.RouterID),
				quoteBoolParam("redistribute-connected", b.RedistributeConnected),
				quoteBoolParam("redistribute-static", b.RedistributeStatic),
				quoteBoolParam("disabled", b.Disabled)))
		}
		babelIfaces := e.dynRoutingMgr.ListBabelInterfaces()
		if len(babelIfaces) > 0 {
			bld.WriteString("\n/routing babel interface\n")
			for _, bi := range babelIfaces {
				bld.WriteString(fmt.Sprintf("add interface=%s instance=%s%s%s%s\n",
					quoteParamVal(bi.Interface),
					quoteParamVal(bi.Instance),
					quoteStrParam("type", bi.Type),
					quoteIntParam("rxcost", bi.RxCost),
					quoteBoolParam("disabled", bi.Disabled)))
			}
		}
	}

	// EIGRP
	eigrps := e.dynRoutingMgr.ListEIGRPInstances()
	if len(eigrps) > 0 {
		bld.WriteString("\n/routing eigrp instance\n")
		for _, eg := range eigrps {
			bld.WriteString(fmt.Sprintf("add name=%s as=%d%s%s%s%s\n",
				quoteParamVal(eg.Name),
				eg.AS,
				quoteStrParam("router-id", eg.RouterID),
				quoteBoolParam("redistribute-connected", eg.RedistributeConnected),
				quoteBoolParam("redistribute-static", eg.RedistributeStatic),
				quoteBoolParam("disabled", eg.Disabled)))
		}
		eigrpIfaces := e.dynRoutingMgr.ListEIGRPInterfaces()
		if len(eigrpIfaces) > 0 {
			bld.WriteString("\n/routing eigrp interface\n")
			for _, ei := range eigrpIfaces {
				bld.WriteString(fmt.Sprintf("add interface=%s instance=%s%s%s%s\n",
					quoteParamVal(ei.Interface),
					quoteParamVal(ei.Instance),
					quoteBoolParam("passive", ei.Passive),
					quoteBoolParam("split-horizon", ei.SplitHorizon),
					quoteBoolParam("disabled", ei.Disabled)))
			}
		}
		eigrpNets := e.dynRoutingMgr.ListEIGRPNetworks()
		if len(eigrpNets) > 0 {
			bld.WriteString("\n/routing eigrp network\n")
			for _, en := range eigrpNets {
				bld.WriteString(fmt.Sprintf("add network=%s instance=%s%s%s\n",
					quoteParamVal(en.Network),
					quoteParamVal(en.Instance),
					quoteStrParam("comment", en.Comment),
					quoteBoolParam("disabled", en.Disabled)))
			}
		}
	}

	// Routing Filters
	filters := e.dynRoutingMgr.ListRoutingFilters()
	if len(filters) > 0 {
		bld.WriteString("\n/routing filter rule\n")
		for _, rf := range filters {
			bld.WriteString(fmt.Sprintf("add chain=%s rule=%s rule-order=%d%s\n",
				quoteParamVal(rf.Chain),
				quoteParamVal(rf.Rule),
				rf.RuleOrder,
				quoteBoolParam("disabled", rf.Disabled)))
		}
	}
}

func (e *Executor) exportUsers(bld *strings.Builder) {
	if e.authMgr == nil {
		return
	}
	users := e.authMgr.ListUsers()
	if len(users) > 0 {
		bld.WriteString("\n/user\n")
		for _, u := range users {
			bld.WriteString(fmt.Sprintf("add name=%s role=%s%s%s\n",
				quoteParamVal(u.Username),
				quoteParamVal(string(u.Role)),
				quoteStrParam("comment", u.Comment),
				quoteBoolParam("disabled", u.Disabled)))
		}
	}
}
