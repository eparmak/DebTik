//go:build linux

package aerohub

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

const gatewayInterface = "aerohub"
const gatewayAlias = "debtik managed AeroHUB gateway"

func ensureGatewayInterface(gatewayIP, pool string) error {
	prefix, err := netip.ParsePrefix(pool)
	if err != nil {
		return fmt.Errorf("invalid address pool: %w", err)
	}
	ip, err := netip.ParseAddr(gatewayIP)
	if err != nil || !ip.Is4() || !prefix.Contains(ip) {
		return fmt.Errorf("gateway IP must be inside the IPv4 address pool")
	}
	if err := checkPoolRouteConflict(prefix.Masked()); err != nil {
		return err
	}
	iface, lookupErr := net.InterfaceByName(gatewayInterface)
	created := false
	if lookupErr == nil {
		out, err := exec.Command("ip", "-details", "link", "show", "dev", gatewayInterface).CombinedOutput()
		if err != nil {
			return fmt.Errorf("inspect existing %s interface: %s: %w", gatewayInterface, strings.TrimSpace(string(out)), err)
		}
		if !strings.Contains(string(out), gatewayAlias) {
			return fmt.Errorf("interface %q already exists and is not managed by DebTik", gatewayInterface)
		}
	} else {
		out, err := exec.Command("ip", "link", "add", gatewayInterface, "type", "dummy").CombinedOutput()
		if err != nil {
			return fmt.Errorf("create %s interface: %s: %w", gatewayInterface, strings.TrimSpace(string(out)), err)
		}
		if _, err := exec.Command("ip", "link", "set", "dev", gatewayInterface, "alias", gatewayAlias).CombinedOutput(); err != nil {
			_, _ = exec.Command("ip", "link", "delete", gatewayInterface).CombinedOutput()
			return fmt.Errorf("mark managed gateway interface: %w", err)
		}
		created = true
		iface, _ = net.InterfaceByName(gatewayInterface)
	}
	if interfaces, err := net.Interfaces(); err == nil {
		for _, other := range interfaces {
			if other.Name == gatewayInterface {
				continue
			}
			addrs, _ := other.Addrs()
			for _, raw := range addrs {
				if a, err := netip.ParsePrefix(raw.String()); err == nil && a.Addr() == ip {
					if created {
						_, _ = exec.Command("ip", "link", "delete", gatewayInterface).CombinedOutput()
					}
					return fmt.Errorf("gateway IP %s is already assigned to interface %s", ip, other.Name)
				}
			}
		}
	}
	if iface == nil {
		return fmt.Errorf("could not find %s interface after creation", gatewayInterface)
	}
	previousIPv4 := []string{}
	if addrs, err := iface.Addrs(); err == nil {
		for _, raw := range addrs {
			if a, err := netip.ParsePrefix(raw.String()); err == nil && a.Addr().Is4() {
				previousIPv4 = append(previousIPv4, a.String())
			}
		}
	}
	if out, err := exec.Command("ip", "-4", "addr", "flush", "dev", gatewayInterface).CombinedOutput(); err != nil {
		return fmt.Errorf("reset managed gateway address: %s: %w", strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("ip", "-4", "addr", "add", fmt.Sprintf("%s/%d", ip, prefix.Bits()), "dev", gatewayInterface).CombinedOutput(); err != nil {
		for _, old := range previousIPv4 {
			_, _ = exec.Command("ip", "-4", "addr", "add", old, "dev", gatewayInterface).CombinedOutput()
		}
		return fmt.Errorf("assign gateway address: %s: %w", strings.TrimSpace(string(out)), err)
	}
	if out, err := exec.Command("ip", "link", "set", "dev", gatewayInterface, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("bring up gateway interface: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func checkPoolRouteConflict(pool netip.Prefix) error {
	out, err := exec.Command("ip", "-j", "-4", "route", "show", "table", "all").CombinedOutput()
	if err != nil {
		return fmt.Errorf("inspect router routes before assigning AeroHUB pool: %s: %w", strings.TrimSpace(string(out)), err)
	}
	var routes []struct {
		Dst string `json:"dst"`
		Dev string `json:"dev"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return fmt.Errorf("decode router routes before assigning AeroHUB pool: %w", err)
	}
	for _, route := range routes {
		if route.Dev == gatewayInterface || route.Dst == "" || route.Dst == "default" {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Dst)
		if err == nil && prefix.Bits() > 0 && prefix.Addr().Is4() && pool.Overlaps(prefix.Masked()) {
			pushed := prefix.Masked()
			if pushed.Bits() < pool.Bits() && pushed.Contains(pool.Addr()) {
				continue
			}
			return fmt.Errorf("AeroHUB pool %s overlaps existing route %s via %s; choose a pool not routed by this router", pool, pushed, route.Dev)
		}
	}
	return nil
}

func removeGatewayInterface() error {
	iface, err := net.InterfaceByName(gatewayInterface)
	if err != nil {
		return nil
	}
	out, err := exec.Command("ip", "-details", "link", "show", "dev", gatewayInterface).CombinedOutput()
	if err != nil {
		return fmt.Errorf("inspect existing %s interface: %s: %w", gatewayInterface, strings.TrimSpace(string(out)), err)
	}
	if !strings.Contains(string(out), gatewayAlias) {
		return fmt.Errorf("interface %q is not managed by DebTik; refusing to remove it", gatewayInterface)
	}
	if out, err = exec.Command("ip", "link", "delete", iface.Name).CombinedOutput(); err != nil {
		return fmt.Errorf("remove managed gateway interface: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
