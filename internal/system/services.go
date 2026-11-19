package system

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// DaemonDef represents static metadata for a managed system daemon or package.
type DaemonDef struct {
	ID          string `json:"id"`
	Unit        string `json:"unit"`
	AltUnits    []string `json:"alt_units,omitempty"`
	Name        string `json:"name"`
	Package     string `json:"package"`
	Category    string `json:"category"`
	Description string `json:"description"`
	CanStop     bool   `json:"can_stop"`
}

// DaemonService represents the live status and operational state of a managed daemon.
type DaemonService struct {
	ID          string `json:"id"`
	Unit        string `json:"unit"`
	Name        string `json:"name"`
	Package     string `json:"package"`
	Category    string `json:"category"`
	Description string `json:"description"`
	LoadState   string `json:"load_state"`   // "loaded", "not-found", etc.
	ActiveState string `json:"active_state"` // "active", "inactive", "failed", "activating"
	SubState    string `json:"sub_state"`    // "running", "dead", "failed", "exited"
	MainPID     int    `json:"main_pid"`
	Uptime      string `json:"uptime"`
	Up          bool   `json:"up"`
	Installed   bool   `json:"installed"`
	CanStop     bool   `json:"can_stop"`
}

// DaemonSummary provides aggregate counters for the dashboard.
type DaemonSummary struct {
	Total     int `json:"total"`
	Up        int `json:"up"`
	Down      int `json:"down"`
	Failed    int `json:"failed"`
	Installed int `json:"installed"`
}

// KnownDaemons is the registry of core routing, networking, VPN, and system daemons.
var KnownDaemons = []DaemonDef{
	{
		ID:          "bird",
		Unit:        "bird.service",
		AltUnits:    []string{"bird2.service"},
		Name:        "BIRD 2 Dynamic Routing",
		Package:     "bird2",
		Category:    "Routing",
		Description: "BGP, OSPF (v2/v3), RIP, Babel, BFD routing daemon",
		CanStop:     true,
	},
	{
		ID:          "frr",
		Unit:        "frr.service",
		Name:        "FRRouting Suite",
		Package:     "frr",
		Category:    "Routing",
		Description: "Cisco EIGRP (eigrpd), Zebra & Multi-protocol routing suite",
		CanStop:     true,
	},
	{
		ID:          "dnsmasq",
		Unit:        "dnsmasq.service",
		Name:        "dnsmasq DNS & DHCP",
		Package:     "dnsmasq",
		Category:    "Networking",
		Description: "Local caching DNS resolver, static host records & DHCP server",
		CanStop:     true,
	},
	{
		ID:          "keepalived",
		Unit:        "keepalived.service",
		Name:        "Keepalived VRRP",
		Package:     "keepalived",
		Category:    "High Availability",
		Description: "Virtual Router Redundancy Protocol (VRRP) clustering & failover",
		CanStop:     true,
	},
	{
		ID:          "strongswan",
		Unit:        "strongswan.service",
		AltUnits:    []string{"charon-systemd.service"},
		Name:        "strongSwan IPsec",
		Package:     "strongswan-swanctl",
		Category:    "VPN",
		Description: "Enterprise Site-to-Site & Roadwarrior IPsec (IKEv1/IKEv2) daemon",
		CanStop:     true,
	},
	{
		ID:          "xl2tpd",
		Unit:        "xl2tpd.service",
		Name:        "xl2tpd L2TP VPN",
		Package:     "xl2tpd",
		Category:    "VPN",
		Description: "Layer 2 Tunneling Protocol (L2TP/IPSec) server and client daemon",
		CanStop:     true,
	},
	{
		ID:          "pptpd",
		Unit:        "pptpd.service",
		Name:        "pptpd PPTP VPN",
		Package:     "pptpd",
		Category:    "VPN",
		Description: "Point-to-Point Tunneling Protocol VPN server with MPPE-128 encryption",
		CanStop:     true,
	},
	{
		ID:          "mstpd",
		Unit:        "mstpd.service",
		Name:        "mstpd Rapid Spanning Tree",
		Package:     "mstpd",
		Category:    "Networking",
		Description: "IEEE 802.1D / 802.1Q Rapid Spanning Tree (RSTP/PVST) daemon for bridges",
		CanStop:     true,
	},
	{
		ID:          "lldpd",
		Unit:        "lldpd.service",
		Name:        "LLDP & CDP Discovery (lldpd)",
		Package:     "lldpd",
		Category:    "Networking",
		Description: "Link Layer Discovery Protocol & Cisco Discovery Protocol daemon",
		CanStop:     true,
	},
	{
		ID:          "ulogd2",
		Unit:        "ulogd2.service",
		AltUnits:    []string{"ulogd.service"},
		Name:        "ulogd2 Netfilter Logger",
		Package:     "ulogd2",
		Category:    "Security",
		Description: "Netfilter NFLOG userspace packet logging daemon for firewall events",
		CanStop:     true,
	},
	{
		ID:          "ssh",
		Unit:        "ssh.service",
		AltUnits:    []string{"sshd.service"},
		Name:        "OpenSSH Server",
		Package:     "openssh-server",
		Category:    "System",
		Description: "System shell and secure remote terminal management access",
		CanStop:     true,
	},
	{
		ID:          "cron",
		Unit:        "cron.service",
		Name:        "System Cron",
		Package:     "cron",
		Category:    "System",
		Description: "Debian system periodic task automation daemon",
		CanStop:     true,
	},
	{
		ID:          "debtik",
		Unit:        "debtik.service",
		Name:        "DebTik Core Engine",
		Package:     "debtik",
		Category:    "Core",
		Description: "Main DebTik network appliance controller, Web GUI & REST API",
		CanStop:     false, // Protected: stopping would drop web management access
	},
}

// GetDaemonServices queries systemd for the status of all registered daemons.
func GetDaemonServices() ([]DaemonService, DaemonSummary, error) {
	// Build the list of units to query
	unitSet := make(map[string]bool)
	var units []string
	for _, d := range KnownDaemons {
		if !unitSet[d.Unit] {
			units = append(units, d.Unit)
			unitSet[d.Unit] = true
		}
		for _, alt := range d.AltUnits {
			if !unitSet[alt] {
				units = append(units, alt)
				unitSet[alt] = true
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	args := append([]string{"show"}, units...)
	args = append(args, "-p", "Id,LoadState,ActiveState,SubState,MainPID,ActiveEnterTimestamp,Description")
	out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	if err != nil {
		return nil, DaemonSummary{}, fmt.Errorf("systemctl show failed: %w", err)
	}

	// Parse units output separated by double newlines or grouped by Id
	unitProps := parseSystemctlShowOutput(out)

	services := make([]DaemonService, 0, len(KnownDaemons))
	summary := DaemonSummary{
		Total: len(KnownDaemons),
	}

	now := time.Now()

	for _, d := range KnownDaemons {
		props := unitProps[d.Unit]
		actualUnit := d.Unit
		if props == nil || props["LoadState"] == "not-found" {
			// Check alt units
			for _, alt := range d.AltUnits {
				if altP, ok := unitProps[alt]; ok && altP["LoadState"] != "not-found" {
					props = altP
					actualUnit = alt
					break
				}
			}
		}

		if props == nil {
			props = map[string]string{
				"Id":          d.Unit,
				"LoadState":   "not-found",
				"ActiveState": "inactive",
				"SubState":    "dead",
			}
		}

		loadState := props["LoadState"]
		activeState := props["ActiveState"]
		subState := props["SubState"]
		pid, _ := strconv.Atoi(props["MainPID"])
		installed := loadState != "not-found" && loadState != ""

		isUp := activeState == "active"
		if isUp {
			summary.Up++
		} else {
			summary.Down++
		}
		if activeState == "failed" || subState == "failed" {
			summary.Failed++
		}
		if installed {
			summary.Installed++
		}

		uptimeStr := "-"
		if isUp {
			uptimeStr = formatSystemdTimestamp(props["ActiveEnterTimestamp"], now)
		}

		services = append(services, DaemonService{
			ID:          d.ID,
			Unit:        actualUnit,
			Name:        d.Name,
			Package:     d.Package,
			Category:    d.Category,
			Description: d.Description,
			LoadState:   loadState,
			ActiveState: activeState,
			SubState:    subState,
			MainPID:     pid,
			Uptime:      uptimeStr,
			Up:          isUp,
			Installed:   installed,
			CanStop:     d.CanStop,
		})
	}

	return services, summary, nil
}

// ControlDaemonService executes start, stop, or restart on a specific daemon by ID.
func ControlDaemonService(id, action string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("invalid action %q (allowed: start, stop, restart)", action)
	}

	var target *DaemonDef
	for i := range KnownDaemons {
		if strings.EqualFold(KnownDaemons[i].ID, id) || strings.EqualFold(KnownDaemons[i].Unit, id) {
			target = &KnownDaemons[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("unknown service %q", id)
	}

	if action == "stop" && !target.CanStop {
		return fmt.Errorf("stopping %s is prohibited to prevent loss of appliance management access", target.Name)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "systemctl", action, target.Unit)
	if out, err := cmd.CombinedOutput(); err != nil {
		// If primary unit fails and alt units exist, try alt
		if len(target.AltUnits) > 0 {
			for _, alt := range target.AltUnits {
				altCmd := exec.CommandContext(ctx, "systemctl", action, alt)
				if altOut, altErr := altCmd.CombinedOutput(); altErr == nil {
					return nil
				} else {
					out = altOut
					err = altErr
				}
			}
		}
		return fmt.Errorf("failed to %s %s: %s (%w)", action, target.Name, strings.TrimSpace(string(out)), err)
	}

	return nil
}

// BulkControlResult stores individual service outcomes for bulk operations.
type BulkControlResult struct {
	Action  string            `json:"action"`
	Results map[string]string `json:"results"`
	Errors  map[string]string `json:"errors,omitempty"`
}

// ControlAllDaemonServices executes a bulk action (start_all, stop_all, restart_all).
func ControlAllDaemonServices(action string) (*BulkControlResult, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	var sysAction string
	switch action {
	case "start_all", "start":
		sysAction = "start"
	case "stop_all", "stop":
		sysAction = "stop"
	case "restart_all", "restart":
		sysAction = "restart"
	default:
		return nil, fmt.Errorf("invalid bulk action %q (allowed: start_all, stop_all, restart_all)", action)
	}

	services, _, err := GetDaemonServices()
	if err != nil {
		return nil, err
	}

	res := &BulkControlResult{
		Action:  action,
		Results: make(map[string]string),
		Errors:  make(map[string]string),
	}

	for _, s := range services {
		// Skip not installed
		if !s.Installed {
			res.Results[s.ID] = "skipped (not installed)"
			continue
		}

		// When stopping all, NEVER stop debtik
		if sysAction == "stop" && !s.CanStop {
			res.Results[s.ID] = "skipped (protected core service)"
			continue
		}

		// If start_all and already up, skip
		if sysAction == "start" && s.Up {
			res.Results[s.ID] = "already running"
			continue
		}

		// If stop_all and already down, skip
		if sysAction == "stop" && !s.Up {
			res.Results[s.ID] = "already stopped"
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "systemctl", sysAction, s.Unit)
		out, cErr := cmd.CombinedOutput()
		cancel()

		if cErr != nil {
			errMsg := strings.TrimSpace(string(out))
			if errMsg == "" {
				errMsg = cErr.Error()
			}
			res.Errors[s.ID] = errMsg
		} else {
			res.Results[s.ID] = sysAction + " ok"
		}
	}

	return res, nil
}

func parseSystemctlShowOutput(data []byte) map[string]map[string]string {
	result := make(map[string]map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	current := make(map[string]string)

	flushCurrent := func() {
		if len(current) > 0 {
			id := current["Id"]
			if id != "" {
				result[id] = current
			}
			current = make(map[string]string)
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			flushCurrent()
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			k := parts[0]
			v := parts[1]
			// If we see Id and current already has Id, flush
			if k == "Id" && current["Id"] != "" && current["Id"] != v {
				flushCurrent()
			}
			current[k] = v
		}
	}
	flushCurrent()
	return result
}

func formatSystemdTimestamp(ts string, now time.Time) string {
	if ts == "" {
		return "-"
	}
	// e.g. "Tue 2026-11-03 09:05:24 UTC"
	// or "2026-11-03 09:05:24 UTC"
	formats := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"2006-01-02 15:04:05 MST",
		time.RFC3339,
	}

	var parsed time.Time
	var err error
	for _, f := range formats {
		parsed, err = time.Parse(f, ts)
		if err == nil {
			break
		}
	}

	if err != nil || parsed.IsZero() {
		return "-"
	}

	dur := now.Sub(parsed)
	if dur < 0 {
		dur = 0
	}

	days := int(dur.Hours() / 24)
	hours := int(dur.Hours()) % 24
	mins := int(dur.Minutes()) % 60
	secs := int(dur.Seconds()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm %ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}
