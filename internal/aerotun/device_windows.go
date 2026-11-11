//go:build windows

package aerotun

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
)

type windowsTun struct {
	device      tun.Device
	name        string
	address     string
	previousDNS []string
	dnsCaptured bool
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
	for _, ip := range servers {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("invalid DNS server %q", ip)
		}
	}
	if !d.dnsCaptured {
		out, err := powershell("$ErrorActionPreference='Stop'; $x=@(Get-DnsClientServerAddress -InterfaceAlias " + psQuote(d.name) + " -ErrorAction Stop | ForEach-Object { $_.ServerAddresses }); ConvertTo-Json -InputObject $x -Compress")
		if err != nil {
			return fmt.Errorf("read existing DNS on adapter %q: %s: %w", d.name, strings.TrimSpace(string(out)), err)
		}
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" && trimmed != "null" {
			if strings.HasPrefix(trimmed, "[") {
				if err := json.Unmarshal([]byte(trimmed), &d.previousDNS); err != nil {
					return fmt.Errorf("decode existing DNS on adapter %q: %w", d.name, err)
				}
			} else {
				var one string
				if err := json.Unmarshal([]byte(trimmed), &one); err != nil {
					return fmt.Errorf("decode existing DNS on adapter %q: %w", d.name, err)
				}
				if one != "" {
					d.previousDNS = []string{one}
				}
			}
		}
		d.dnsCaptured = true
	}
	quoted := make([]string, len(servers))
	for i, server := range servers {
		quoted[i] = psQuote(server)
	}
	out, err := powershell("$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name " + psQuote(d.name) + " -ErrorAction Stop; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @( " + strings.Join(quoted, ",") + " ) -ErrorAction Stop")
	if err != nil {
		return fmt.Errorf("set DNS %v on adapter %q: %s: %w", servers, d.name, strings.TrimSpace(string(out)), err)
	}
	return nil
}
func (d *windowsTun) ResetDNS() error {
	if !d.dnsCaptured {
		return nil
	}
	var script string
	if len(d.previousDNS) == 0 {
		script = "$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name " + psQuote(d.name) + " -ErrorAction Stop; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction Stop"
	} else {
		quoted := make([]string, len(d.previousDNS))
		for i, server := range d.previousDNS {
			quoted[i] = psQuote(server)
		}
		script = "$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name " + psQuote(d.name) + " -ErrorAction Stop; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @( " + strings.Join(quoted, ",") + " ) -ErrorAction Stop"
	}
	out, err := powershell(script)
	if err != nil {
		return fmt.Errorf("restore DNS on adapter %q: %s: %w", d.name, strings.TrimSpace(string(out)), err)
	}
	return nil
}
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func powershell(script string) ([]byte, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	return cmd.CombinedOutput()
}
func packetTruncated(_ int) bool                          { return false }
func configureDevicePeer(_ VirtualDevice, _ net.IP) error { return nil }
func deviceBackend(_ VirtualDevice) string                { return "wintun" }
func deviceEndpoint(_ VirtualDevice) string               { return "" }
func deviceMTUNames(dev VirtualDevice) []string           { return []string{dev.Name()} }
