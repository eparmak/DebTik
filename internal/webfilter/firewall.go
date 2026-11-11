package webfilter

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
)

const (
	NatChain     = "DEBTIK_WEBFILTER"
	ForwardChain = "DEBTIK_WF_FORWARD"
)

// ApplyFirewallRules installs iptables redirection for selected interfaces and subnets
func ApplyFirewallRules(settings WebFilterSettings) error {
	// First clean existing rules
	RemoveFirewallRules()

	if !settings.Enabled {
		return nil
	}

	listenPort := settings.ListenPort
	if listenPort <= 0 {
		listenPort = 5354
	}

	// 1. NAT Table: create or flush custom chain
	_ = exec.Command("iptables", "-t", "nat", "-N", NatChain).Run()
	_ = exec.Command("iptables", "-t", "nat", "-F", NatChain).Run()

	// Ensure PREROUTING jumps to DEBTIK_WEBFILTER
	checkNat := exec.Command("iptables", "-t", "nat", "-C", "PREROUTING", "-j", NatChain).Run()
	if checkNat != nil {
		_ = exec.Command("iptables", "-t", "nat", "-A", "PREROUTING", "-j", NatChain).Run()
	}

	// 2. Bypass IPs
	for _, ip := range settings.BypassIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-s", ip, "-j", "RETURN").Run()
		}
	}

	hasSpecificTarget := false

	// 3. Intercept Interfaces
	for _, iface := range settings.InterceptInterfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" && iface != "*" && iface != "all" {
			hasSpecificTarget = true
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-i", iface, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-i", iface, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
		}
	}

	// 4. Intercept Subnets
	for _, subnet := range settings.InterceptSubnets {
		subnet = strings.TrimSpace(subnet)
		if subnet != "" && subnet != "*" && subnet != "all" {
			hasSpecificTarget = true
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
		}
	}

	// 5. Default fallback: If no specific interfaces or subnets are configured (or wildcard *), intercept all LAN/private subnets
	if !hasSpecificTarget {
		defaultLanSubnets := []string{
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"100.64.0.0/10",
		}
		for _, subnet := range defaultLanSubnets {
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
			_ = exec.Command("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort)).Run()
		}
	}

	// 6. Block DoH / DoT (port 853) if enabled
	if settings.BlockDoH {
		_ = exec.Command("iptables", "-N", ForwardChain).Run()
		_ = exec.Command("iptables", "-F", ForwardChain).Run()

		checkFwd := exec.Command("iptables", "-C", "FORWARD", "-j", ForwardChain).Run()
		if checkFwd != nil {
			_ = exec.Command("iptables", "-I", "FORWARD", "1", "-j", ForwardChain).Run()
		}

		_ = exec.Command("iptables", "-A", ForwardChain, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset").Run()
		_ = exec.Command("iptables", "-A", ForwardChain, "-p", "udp", "--dport", "853", "-j", "REJECT").Run()

		// Block direct DoH to well-known public DoH resolver IPs
		dohIPs := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"}
		for _, ip := range dohIPs {
			_ = exec.Command("iptables", "-A", ForwardChain, "-d", ip, "-p", "tcp", "--dport", "443", "-j", "REJECT", "--reject-with", "tcp-reset").Run()
			_ = exec.Command("iptables", "-A", ForwardChain, "-d", ip, "-p", "udp", "--dport", "443", "-j", "REJECT").Run()
		}
	}

	log.Printf("[WebFilter] Firewall interception applied (port -> %d, specific=%v)", listenPort, hasSpecificTarget)
	return nil
}

// RemoveFirewallRules cleanly tears down DebTik webfilter iptables chains
func RemoveFirewallRules() {
	// Remove from PREROUTING
	for {
		err := exec.Command("iptables", "-t", "nat", "-D", "PREROUTING", "-j", NatChain).Run()
		if err != nil {
			break
		}
	}
	_ = exec.Command("iptables", "-t", "nat", "-F", NatChain).Run()
	_ = exec.Command("iptables", "-t", "nat", "-X", NatChain).Run()

	// Remove from FORWARD
	for {
		err := exec.Command("iptables", "-D", "FORWARD", "-j", ForwardChain).Run()
		if err != nil {
			break
		}
	}
	_ = exec.Command("iptables", "-F", ForwardChain).Run()
	_ = exec.Command("iptables", "-X", ForwardChain).Run()
}
