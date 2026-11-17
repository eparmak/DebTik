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
	var firstErr error
	run := func(name string, args ...string) {
		if firstErr != nil {
			return
		}
		if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			firstErr = fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
		}
	}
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
	run("iptables", "-t", "nat", "-N", NatChain)
	run("iptables", "-t", "nat", "-F", NatChain)

	// Ensure PREROUTING jumps to DEBTIK_WEBFILTER
	checkNat := exec.Command("iptables", "-t", "nat", "-C", "PREROUTING", "-j", NatChain).Run()
	if checkNat != nil {
		run("iptables", "-t", "nat", "-A", "PREROUTING", "-j", NatChain)
	}

	// 2. Bypass IPs
	for _, ip := range settings.BypassIPs {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			run("iptables", "-t", "nat", "-A", NatChain, "-s", ip, "-j", "RETURN")
		}
	}

	hasSpecificTarget := false

	// 3. Intercept Interfaces
	for _, iface := range settings.InterceptInterfaces {
		iface = strings.TrimSpace(iface)
		if iface != "" && iface != "*" && iface != "all" {
			hasSpecificTarget = true
			run("iptables", "-t", "nat", "-A", NatChain, "-i", iface, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
			run("iptables", "-t", "nat", "-A", NatChain, "-i", iface, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
		}
	}

	// 4. Intercept Subnets
	for _, subnet := range settings.InterceptSubnets {
		subnet = strings.TrimSpace(subnet)
		if subnet != "" && subnet != "*" && subnet != "all" {
			hasSpecificTarget = true
			run("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
			run("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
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
			run("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
			run("iptables", "-t", "nat", "-A", NatChain, "-s", subnet, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", fmt.Sprintf("%d", listenPort))
		}
	}

	// Restrict encrypted-DNS rules to the same clients as DNS interception.
	// Explicit bypasses must also bypass these rules, including Private DNS.
	if settings.BlockDoH {
		run("iptables", "-N", ForwardChain)
		run("iptables", "-F", ForwardChain)
		if exec.Command("iptables", "-C", "FORWARD", "-j", ForwardChain).Run() != nil {
			run("iptables", "-I", "FORWARD", "1", "-j", ForwardChain)
		}
		for _, ip := range settings.BypassIPs {
			if ip = strings.TrimSpace(ip); ip != "" {
				run("iptables", "-A", ForwardChain, "-s", ip, "-j", "RETURN")
			}
		}
		var scopes [][]string
		for _, iface := range settings.InterceptInterfaces {
			if iface = strings.TrimSpace(iface); iface != "" && iface != "*" && iface != "all" {
				scopes = append(scopes, []string{"-i", iface})
			}
		}
		for _, subnet := range settings.InterceptSubnets {
			if subnet = strings.TrimSpace(subnet); subnet != "" && subnet != "*" && subnet != "all" {
				scopes = append(scopes, []string{"-s", subnet})
			}
		}
		if len(scopes) == 0 {
			for _, subnet := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
				scopes = append(scopes, []string{"-s", subnet})
			}
		}
		for _, scope := range scopes {
			for _, proto := range []string{"tcp", "udp"} {
				args := append([]string{"-A", ForwardChain}, scope...)
				args = append(args, "-p", proto, "--dport", "853", "-j", "REJECT")
				run("iptables", args...)
				for _, ip := range []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"} {
					args = append([]string{"-A", ForwardChain}, scope...)
					args = append(args, "-d", ip, "-p", proto, "--dport", "443", "-j", "REJECT")
					run("iptables", args...)
				}
			}
		}
	}

	if firstErr != nil {
		RemoveFirewallRules()
		return firstErr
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
