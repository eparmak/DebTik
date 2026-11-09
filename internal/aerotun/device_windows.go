//go:build windows

package aerotun

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

type windowsTun struct {
	device      tun.Device
	name        string
	address     string
	previousDNS map[string][]string
	dnsCaptured map[string]bool
}

func CreateDevice(name string, mtu int, localCIDR string) (VirtualDevice, error) {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter (run as Administrator): %w", err)
	}
	actual, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	prefix, err := netip.ParsePrefix(localCIDR)
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("invalid tunnel address: %w", err)
	}
	ps := fmt.Sprintf("$a=Get-NetIPAddress -InterfaceAlias %s -IPAddress %s -ErrorAction SilentlyContinue; if ($null -eq $a) { New-NetIPAddress -InterfaceAlias %s -IPAddress %s -PrefixLength %d -AddressFamily %s -PolicyStore ActiveStore -ErrorAction Stop | Out-Null }", psQuote(actual), psQuote(prefix.Addr().String()), psQuote(actual), psQuote(prefix.Addr().String()), prefix.Bits(), map[bool]string{true: "IPv4", false: "IPv6"}[prefix.Addr().Is4()])
	if out, err := powershell(ps); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("configure Wintun address: %s: %w", out, err)
	}
	return &windowsTun{device: dev, name: actual, address: prefix.Addr().String()}, nil
}
func (d *windowsTun) Read(buf []byte) (int, error) {
	sizes := []int{0}
	n, err := d.device.Read([][]byte{buf}, sizes, 0)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	return sizes[0], nil
}
func (d *windowsTun) Write(buf []byte) (int, error) {
	n, err := d.device.Write([][]byte{buf}, 0)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, fmt.Errorf("Wintun accepted %d packets", n)
	}
	return len(buf), nil
}
func (d *windowsTun) Close() error {
	if d.address != "" {
		_, _ = powershell("Get-NetIPAddress -InterfaceAlias " + psQuote(d.name) + " -IPAddress " + psQuote(d.address) + " -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue")
	}
	return d.device.Close()
}
func (d *windowsTun) Name() string { return d.name }
func (d *windowsTun) SetDNS(servers []string) error {
	if len(servers) == 0 {
		return nil
	}
	byFamily := map[string][]string{"IPv4": {}, "IPv6": {}}
	for _, ip := range servers {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return fmt.Errorf("invalid DNS server %q", ip)
		}
		family := "IPv6"
		if parsed.To4() != nil {
			family = "IPv4"
		}
		byFamily[family] = append(byFamily[family], ip)
	}
	if d.previousDNS == nil {
		d.previousDNS = make(map[string][]string)
		d.dnsCaptured = make(map[string]bool)
	}
	for family, values := range byFamily {
		if len(values) == 0 {
			continue
		}
		if !d.dnsCaptured[family] {
			out, err := powershell("$ErrorActionPreference='Stop'; @(Get-DnsClientServerAddress -InterfaceAlias " + psQuote(d.name) + " -AddressFamily " + family + " -ErrorAction Stop).ServerAddresses | ConvertTo-Json -Compress")
			if err != nil {
				return fmt.Errorf("read existing %s DNS on adapter %q: %s: %w", family, d.name, strings.TrimSpace(string(out)), err)
			}
			trimmed := strings.TrimSpace(string(out))
			var previous []string
			if trimmed != "" && trimmed != "null" {
				if strings.HasPrefix(trimmed, "[") {
					_ = json.Unmarshal([]byte(trimmed), &previous)
				} else {
					var one string
					if json.Unmarshal([]byte(trimmed), &one) == nil && one != "" {
						previous = []string{one}
					}
				}
			}
			d.previousDNS[family] = previous
			d.dnsCaptured[family] = true
		}
		quoted := make([]string, len(values))
		for i, s := range values {
			quoted[i] = psQuote(s)
		}
		out, err := powershell("$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name " + psQuote(d.name) + " -ErrorAction Stop; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily " + family + " -ServerAddresses @( " + strings.Join(quoted, ",") + " ) -ErrorAction Stop")
		if err != nil {
			return fmt.Errorf("set %s DNS %v on adapter %q: %s: %w", family, values, d.name, strings.TrimSpace(string(out)), err)
		}
	}
	return nil
}
func (d *windowsTun) ResetDNS() error {
	var first error
	for family, captured := range d.dnsCaptured {
		if !captured {
			continue
		}
		previous := d.previousDNS[family]
		var script string
		if len(previous) == 0 {
			script = "Set-DnsClientServerAddress -InterfaceAlias " + psQuote(d.name) + " -AddressFamily " + family + " -ResetServerAddresses -ErrorAction Stop"
		} else {
			quoted := make([]string, len(previous))
			for i, s := range previous {
				quoted[i] = psQuote(s)
			}
			script = "Set-DnsClientServerAddress -InterfaceAlias " + psQuote(d.name) + " -AddressFamily " + family + " -ServerAddresses @( " + strings.Join(quoted, ",") + " ) -ErrorAction Stop"
		}
		if out, err := powershell(script); err != nil && first == nil {
			first = fmt.Errorf("restore %s DNS on adapter %q: %s: %w", family, d.name, strings.TrimSpace(string(out)), err)
		}
	}
	return first
}
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func powershell(script string) ([]byte, error) {
	return exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).CombinedOutput()
}
func packetTruncated(_ int) bool                          { return false }
func configureDevicePeer(_ VirtualDevice, _ net.IP) error { return nil }
func deviceBackend(_ VirtualDevice) string                { return "wintun" }
func deviceMTUNames(dev VirtualDevice) []string           { return []string{dev.Name()} }
