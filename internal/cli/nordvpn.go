package cli

import (
	"fmt"
	"strconv"
	"strings"

	"debtik/internal/auth"
	"debtik/internal/vpn"
)

func (e *Executor) handleNordVPN(parts []string, user *auth.PublicUser) string {
	if e.vpnMgr == nil || e.vpnMgr.NordVPN == nil {
		return ColorRed + "NordVPN manager is not initialized.\n" + ColorReset
	}

	if len(parts) == 0 || parts[0] == "print" || parts[0] == "pr" || parts[0] == "show" {
		tunnels := e.vpnMgr.NordVPN.ListTunnels()
		tbl := NewTable("#", "FLAGS", "NAME", "COUNTRY", "SERVER", "MODE", "TABLE", "SUBNETS", "STATUS", "RX/TX")
		for idx, t := range tunnels {
			flags := "A"
			if t.Disabled {
				flags = "X"
			}
			status := "stopped"
			if t.Running {
				if t.Connected {
					status = "connected"
				} else {
					status = "connecting"
				}
			}
			if t.LastError != "" && !t.Connected {
				status = "error: " + t.LastError
			}
			srv := t.ServerHostname
			if srv == "" {
				srv = "(auto)"
			}
			if t.ServerLoad > 0 {
				srv = fmt.Sprintf("%s (%d%%)", srv, t.ServerLoad)
			}
			rxt := fmt.Sprintf("%d / %d", t.RxBytes, t.TxBytes)
			tbl.AddRow(
				fmt.Sprintf("%d", idx),
				flags,
				t.Name,
				t.Country,
				srv,
				t.RoutingMode,
				fmt.Sprintf("%d", t.TableID),
				strings.Join(t.SourceSubnets, ","),
				status,
				rxt,
			)
		}
		return tbl.String()
	}

	sub := strings.ToLower(parts[0])
	switch sub {
	case "account", "accounts":
		return e.handleNordVPNAccount(parts[1:], user)

	case "country", "countries":
		refresh := len(parts) > 1 && (parts[1] == "refresh" || parts[1] == "sync")
		countries, err := e.vpnMgr.NordVPN.ListCountries(refresh)
		if err != nil && len(countries) == 0 {
			return ColorRed + "Error fetching countries: " + err.Error() + "\n" + ColorReset
		}
		tbl := NewTable("ID", "CODE", "NAME")
		for _, c := range countries {
			tbl.AddRow(fmt.Sprintf("%d", c.ID), c.Code, c.Name)
		}
		return tbl.String()

	case "server", "servers":
		_, params := parseArgs(parts[1:])
		country := params["country"]
		group := params["group"]
		limit := 20
		if v, ok := params["limit"]; ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = n
			}
		}
		refresh := params["refresh"] == "yes" || params["refresh"] == "true"
		servers, err := e.vpnMgr.NordVPN.FetchServers(country, group, limit, refresh)
		if err != nil && len(servers) == 0 {
			return ColorRed + "Error fetching servers: " + err.Error() + "\n" + ColorReset
		}
		tbl := NewTable("HOSTNAME", "IP", "COUNTRY", "CITY", "LOAD", "PUBLIC KEY")
		for _, s := range servers {
			tbl.AddRow(s.Hostname, s.Station, s.CountryCode, s.City, fmt.Sprintf("%d%%", s.Load), s.PublicKey)
		}
		return tbl.String()

	case "add":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		_, params := parseArgs(parts[1:])
		name := params["name"]
		if name == "" {
			return ColorRed + "Usage: /interface nordvpn add name=<nvpn-de> [account=<id|name>] [country=DE] [city=...] [group=standard|p2p|double_vpn|onion|obfuscated|dedicated_ip] [routing-mode=policy|default|table_only] [src-address=192.168.10.0/24] [auto-nat=yes] [kill-switch=yes] [nord-dns=yes] [auto-failover=yes]\n" + ColorReset
		}
		tun := vpn.NordVPNTunnel{
			Name:          name,
			AccountID:     params["account"],
			PrivateKey:    params["private-key"],
			SelectionMode: params["selection-mode"],
			Country:       params["country"],
			City:          params["city"],
			Group:         params["group"],
			ServerIP:      params["server-ip"],
			ServerHostname: params["server-hostname"],
			ServerPublicKey: params["server-pubkey"],
			RoutingMode:   params["routing-mode"],
			AutoNAT:       params["auto-nat"] != "no" && params["auto-nat"] != "false",
			MSSClamp:      params["mss-clamp"] != "no" && params["mss-clamp"] != "false",
			KillSwitch:    params["kill-switch"] == "yes" || params["kill-switch"] == "true",
			UseNordDNS:    params["nord-dns"] == "yes" || params["nord-dns"] == "true",
			CustomDNS:     params["custom-dns"],
			AutoFailover:  params["auto-failover"] == "yes" || params["auto-failover"] == "true",
			Disabled:      params["disabled"] == "yes" || params["disabled"] == "true",
			Comment:       params["comment"],
		}
		if v, ok := params["src-address"]; ok && v != "" {
			tun.SourceSubnets = strings.Split(v, ",")
		}
		if v, ok := params["bypass"]; ok && v != "" {
			tun.BypassSubnets = strings.Split(v, ",")
		}
		if v, ok := params["table"]; ok {
			fmt.Sscanf(v, "%d", &tun.TableID)
		}
		if v, ok := params["mtu"]; ok {
			fmt.Sscanf(v, "%d", &tun.MTU)
		}
		if v, ok := params["fwmark"]; ok {
			fmt.Sscanf(v, "%d", &tun.FirewallMark)
		}
		if tun.ServerIP != "" && tun.SelectionMode == "" {
			tun.SelectionMode = "manual"
		}
		saved, err := e.vpnMgr.NordVPN.SaveTunnel(tun)
		if err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s (%s) saved.\n", saved.Name, saved.ID) + ColorReset

	case "remove", "rem", "delete":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn remove <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.DeleteTunnel(target); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s removed.\n", pos[0]) + ColorReset

	case "enable":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn enable <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.SetTunnelState(target, false); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s enabled.\n", pos[0]) + ColorReset

	case "disable":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn disable <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.SetTunnelState(target, true); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s disabled.\n", pos[0]) + ColorReset

	case "connect", "start":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn connect <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.StartTunnel(target); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s connected.\n", pos[0]) + ColorReset

	case "disconnect", "stop":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn disconnect <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.StopTunnel(target); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s disconnected.\n", pos[0]) + ColorReset

	case "reconnect", "rotate":
		if user.Role == auth.RoleRead {
			return ColorRed + "Permission denied\n" + ColorReset
		}
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn reconnect <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		if err := e.vpnMgr.NordVPN.ReconnectTunnel(target); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN tunnel %s rotated & reconnected.\n", pos[0]) + ColorReset

	case "public-ip", "ip":
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn public-ip <#|name|id>\n" + ColorReset
		}
		target := resolveNordVPNTunnelTarget(e.vpnMgr.NordVPN, pos[0])
		ip, err := e.vpnMgr.NordVPN.CheckPublicIP(target)
		if err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("Public Exit IP (%s): %s\n", pos[0], ip) + ColorReset

	default:
		return ColorRed + "Usage: /interface nordvpn [print|account|countries|servers|add|remove|enable|disable|connect|disconnect|reconnect|public-ip]\n" + ColorReset
	}
}

func resolveNordVPNTunnelTarget(mgr *vpn.NordVPNManager, target string) string {
	tunnels := mgr.ListTunnels()
	if idx, err := strconv.Atoi(target); err == nil && idx >= 0 && idx < len(tunnels) {
		return tunnels[idx].ID
	}
	return target
}

func (e *Executor) handleNordVPNAccount(parts []string, user *auth.PublicUser) string {
	if len(parts) == 0 || parts[0] == "print" || parts[0] == "pr" {
		accs := e.vpnMgr.NordVPN.ListAccounts()
		tbl := NewTable("#", "ID", "NAME", "STATUS", "PUBLIC KEY", "LAST SYNCED")
		for idx, a := range accs {
			tbl.AddRow(fmt.Sprintf("%d", idx), a.ID, a.Name, a.Status, a.PublicKey, a.LastSyncedAt)
		}
		return tbl.String()
	}

	if user.Role == auth.RoleRead {
		return ColorRed + "Permission denied\n" + ColorReset
	}

	sub := strings.ToLower(parts[0])
	switch sub {
	case "add":
		_, params := parseArgs(parts[1:])
		name := params["name"]
		if name == "" {
			return ColorRed + "Usage: /interface nordvpn account add name=<label> [token=<access_token>] [private-key=<wg_key>]\n" + ColorReset
		}
		acc := vpn.NordVPNAccount{
			Name:        name,
			AccessToken: params["token"],
			PrivateKey:  params["private-key"],
			Comment:     params["comment"],
		}
		saved, err := e.vpnMgr.NordVPN.SaveAccount(acc)
		if err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("NordVPN account %s (%s) saved [status: %s].\n", saved.Name, saved.ID, saved.Status) + ColorReset

	case "sync":
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn account sync <#|name|id>\n" + ColorReset
		}
		target := pos[0]
		accs := e.vpnMgr.NordVPN.ListAccounts()
		if idx, err := strconv.Atoi(target); err == nil && idx >= 0 && idx < len(accs) {
			target = accs[idx].ID
		}
		synced, err := e.vpnMgr.NordVPN.SyncAccountCredentials(target)
		if err != nil {
			return ColorRed + "Sync failed: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + fmt.Sprintf("Synced NordLynx credentials for %s (Public Key: %s).\n", synced.Name, synced.PublicKey) + ColorReset

	case "remove", "rem", "delete":
		pos, _ := parseArgs(parts[1:])
		if len(pos) == 0 {
			return ColorRed + "Usage: /interface nordvpn account remove <#|name|id>\n" + ColorReset
		}
		target := pos[0]
		accs := e.vpnMgr.NordVPN.ListAccounts()
		if idx, err := strconv.Atoi(target); err == nil && idx >= 0 && idx < len(accs) {
			target = accs[idx].ID
		}
		if err := e.vpnMgr.NordVPN.DeleteAccount(target); err != nil {
			return ColorRed + "Error: " + err.Error() + "\n" + ColorReset
		}
		return ColorGreen + "NordVPN account removed.\n" + ColorReset

	default:
		return ColorRed + "Usage: /interface nordvpn account [print|add|sync|remove]\n" + ColorReset
	}
}
