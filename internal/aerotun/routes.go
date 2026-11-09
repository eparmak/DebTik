//go:build linux

package aerotun

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
)

func runIP(args ...string) ([]byte, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("ip %v: %s: %w", args, out, err)
	}
	return out, nil
}

type routeManager struct {
	run   func(...string) ([]byte, error)
	owned [][]string
}

func newRouteManager() routeManager { return routeManager{run: runIP} }

func (r *routeManager) add(args ...string) error {
	return r.addFamily("-4", args...)
}
func (r *routeManager) addFamily(family string, args ...string) error {
	if _, err := r.run(append([]string{family, "route", "add"}, args...)...); err != nil {
		return err
	}
	r.owned = append(r.owned, append([]string{family}, args...))
	return nil
}
func (r *routeManager) installPeer(name string, peer net.IP) error {
	family, hostPrefix := "-4", "/32"
	if peer.To4() == nil {
		family, hostPrefix = "-6", "/128"
	}
	return r.addFamily(family, peer.String()+hostPrefix, "dev", name)
}
func (r *routeManager) cleanup() {
	for i := len(r.owned) - 1; i >= 0; i-- {
		family, args := "-4", r.owned[i]
		if len(args) > 0 && (args[0] == "-4" || args[0] == "-6") {
			family, args = args[0], args[1:]
		}
		_, _ = r.run(append([]string{family, "route", "del"}, args...)...)
	}
	r.owned = nil
}
func (r *routeManager) installPrefixes(name string, prefixes []string, gateway string) error {
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			r.cleanup()
			return fmt.Errorf("invalid pushed route %q", raw)
		}
		family := "-4"
		if prefix.Addr().Is6() {
			family = "-6"
		}
		args := []string{prefix.Masked().String()}
		if gateway != "" {
			args = append(args, "via", gateway)
		}
		args = append(args, "dev", name)
		if err := r.addFamily(family, args...); err != nil {
			r.cleanup()
			return err
		}
	}
	return nil
}
func (r *routeManager) install(name string, endpoint net.IP, gateway string) (err error) {
	if endpoint.To4() == nil {
		return fmt.Errorf("default route currently requires an IPv4 remote endpoint")
	}
	defer func() {
		if err != nil {
			r.cleanup()
		}
	}()
	out, err := r.run("-j", "-4", "route", "get", endpoint.String())
	if err != nil {
		return err
	}
	var paths []struct {
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
	}
	if err = json.Unmarshal(out, &paths); err != nil {
		return err
	}
	if len(paths) != 1 || paths[0].Dev == "" || paths[0].Dev == name {
		return fmt.Errorf("cannot find independent underlay route to remote endpoint")
	}
	host := endpoint.String() + "/32"
	// Preserve a pre-existing host route. Never replace routes owned by others.
	out, err = r.run("-j", "-4", "route", "show", "exact", host)
	if err != nil {
		return err
	}
	var existing []json.RawMessage
	if err = json.Unmarshal(out, &existing); err != nil {
		return err
	}
	if len(existing) == 0 {
		args := []string{host}
		if paths[0].Gateway != "" {
			args = append(args, "via", paths[0].Gateway)
		}
		args = append(args, "dev", paths[0].Dev)
		if err = r.add(args...); err != nil {
			return err
		}
	}
	// Split defaults leave the original default intact, so stopping/rolling back
	// removes only our routes. A pinned endpoint stays outside the tunnel.
	args := func(prefix string) []string {
		if gateway != "" {
			return []string{prefix, "via", gateway, "dev", name}
		}
		return []string{prefix, "dev", name}
	}
	if err = r.add(args("0.0.0.0/1")...); err != nil {
		return err
	}
	if err = r.add(args("128.0.0.0/1")...); err != nil {
		return err
	}
	return nil
}
