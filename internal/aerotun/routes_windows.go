//go:build windows

package aerotun

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

type windowsRoute struct {
	prefix, iface, nextHop string
	family                 string
	index                  int
}
type routeManager struct{ owned []windowsRoute }

func newRouteManager() routeManager { return routeManager{} }

func runIP(args ...string) ([]byte, error) {
	if len(args) < 5 || args[1] != "route" || args[2] != "add" && args[2] != "del" {
		return nil, fmt.Errorf("unsupported Windows route operation: %s", strings.Join(args, " "))
	}
	action, prefix, iface, nextHop := args[2], args[3], "", ""
	for i := 4; i < len(args); i++ {
		if args[i] == "dev" && i+1 < len(args) {
			iface = args[i+1]
			i++
		} else if args[i] == "via" && i+1 < len(args) {
			nextHop = args[i+1]
			i++
		}
	}
	if iface == "" {
		return nil, fmt.Errorf("route interface is required")
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return nil, err
	}
	if nextHop == "" {
		if p.Addr().Is4() {
			nextHop = "0.0.0.0"
		} else {
			nextHop = "::"
		}
	}
	verb := "New-NetRoute"
	if action == "del" {
		verb = "Remove-NetRoute"
	}
	script := fmt.Sprintf("%s -DestinationPrefix %s -InterfaceAlias %s -NextHop %s -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop", verb, psQuote(p.Masked().String()), psQuote(iface), psQuote(nextHop))
	return powershell(script)
}
func (r *routeManager) addFamily(family string, args ...string) error {
	all := append([]string{family, "route", "add"}, args...)
	if _, err := runIP(all...); err != nil {
		return err
	}
	prefix, iface, nextHop := "", "", ""
	for i := 3; i < len(all); i++ {
		if prefix == "" {
			prefix = all[i]
			continue
		}
		if all[i] == "dev" && i+1 < len(all) {
			iface = all[i+1]
			i++
		} else if all[i] == "via" && i+1 < len(all) {
			nextHop = all[i+1]
			i++
		}
	}
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return err
	}
	if nextHop == "" {
		if p.Addr().Is4() {
			nextHop = "0.0.0.0"
		} else {
			nextHop = "::"
		}
	}
	r.owned = append(r.owned, windowsRoute{prefix: p.Masked().String(), iface: iface, nextHop: nextHop, family: family})
	return nil
}
func (r *routeManager) add(args ...string) error { return r.addFamily("-4", args...) }
func (r *routeManager) installPeer(name string, peer net.IP) error {
	family, hostPrefix := "-4", "/32"
	if peer.To4() == nil {
		family, hostPrefix = "-6", "/128"
	}
	return r.addFamily(family, peer.String()+hostPrefix, "dev", name)
}
func (r *routeManager) cleanup() {
	for i := len(r.owned) - 1; i >= 0; i-- {
		x := r.owned[i]
		script := fmt.Sprintf("Remove-NetRoute -DestinationPrefix %s -InterfaceAlias %s -NextHop %s -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue", psQuote(x.prefix), psQuote(x.iface), psQuote(x.nextHop))
		if x.index > 0 {
			script = fmt.Sprintf("Remove-NetRoute -DestinationPrefix %s -InterfaceIndex %d -NextHop %s -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue", psQuote(x.prefix), x.index, psQuote(x.nextHop))
		}
		_, _ = powershell(script)
	}
	r.owned = nil
}
func (r *routeManager) installPrefixes(name string, prefixes []string, gateway string) error {
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			r.cleanup()
			return fmt.Errorf("invalid pushed route %q", raw)
		}
		fam := "-4"
		if p.Addr().Is6() {
			fam = "-6"
		}
		if p.Bits() == 0 {
			r.cleanup()
			return fmt.Errorf("default route must be requested using the AeroHUB default-route option")
		}
		args := []string{p.Masked().String()}
		if gateway != "" {
			args = append(args, "via", gateway)
		}
		args = append(args, "dev", name)
		if err = r.addFamily(fam, args...); err != nil {
			r.cleanup()
			return err
		}
	}
	return nil
}
func (r *routeManager) install(name string, endpoint net.IP, gateway string) error {
	if endpoint == nil || endpoint.To4() == nil {
		return fmt.Errorf("Windows full-tunnel routing currently requires an IPv4 endpoint")
	}
	out, err := powershell("$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; if ($null -eq $r) { throw 'No active IPv4 default route' }; Write-Output ($r.InterfaceIndex.ToString()+'|'+$r.NextHop)")
	if err != nil {
		return fmt.Errorf("find Windows underlay route: %s: %w", out, err)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) != 2 || parts[0] == "" {
		return fmt.Errorf("could not read Windows underlay route")
	}
	// Protect the hub endpoint from the split default routes.
	pinned := endpoint.String() + "/32"
	pinPS := fmt.Sprintf("New-NetRoute -DestinationPrefix %s -InterfaceIndex %s -NextHop %s -PolicyStore ActiveStore -ErrorAction Stop", psQuote(pinned), parts[0], psQuote(parts[1]))
	if _, err = powershell(pinPS); err != nil {
		return fmt.Errorf("pin AeroHUB endpoint route: %w", err)
	}
	r.owned = append(r.owned, windowsRoute{prefix: pinned, nextHop: parts[1], family: "-4", index: parseDecimal(parts[0])})
	first, second := []string{"0.0.0.0/1", "dev", name}, []string{"128.0.0.0/1", "dev", name}
	if gateway != "" {
		first, second = []string{"0.0.0.0/1", "via", gateway, "dev", name}, []string{"128.0.0.0/1", "via", gateway, "dev", name}
	}
	if err = r.addFamily("-4", first...); err != nil {
		r.cleanup()
		return err
	}
	if err = r.addFamily("-4", second...); err != nil {
		r.cleanup()
		return err
	}
	return nil
}
func parseDecimal(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}
