package reverseproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

var (
	// GeoIPZonesDir points to DebTik GeoIP zone cache
	GeoIPZonesDir = "/etc/debtik/firewall/geoip/zones"

	// AddressListsFile points to DebTik address list storage
	AddressListsFile = "/etc/debtik/firewall/address_lists.json"

	geoCacheMu sync.RWMutex
	geoCache   = make(map[string][]*net.IPNet)

	// AddressListProvider can be overridden in tests
	addressListLoader = defaultLoadAddressLists
)

// SetGeoIPZonesDir allows changing zone dir (used in tests)
func SetGeoIPZonesDir(dir string) {
	geoCacheMu.Lock()
	defer geoCacheMu.Unlock()
	GeoIPZonesDir = dir
	geoCache = make(map[string][]*net.IPNet)
}

// ResetGeoCache clears loaded country subnet cache
func ResetGeoCache() {
	geoCacheMu.Lock()
	defer geoCacheMu.Unlock()
	geoCache = make(map[string][]*net.IPNet)
}

// ExtractClientIP retrieves the real client IP from standard HTTP headers or RemoteAddr.
func ExtractClientIP(r *http.Request) net.IP {
	if r == nil {
		return nil
	}

	// 1. Check X-Forwarded-For: client, proxy1, proxy2...
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		first := strings.TrimSpace(parts[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip
		}
	}

	// 2. Check X-Real-IP
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil {
			return ip
		}
	}

	// 3. Fallback to RemoteAddr
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return net.ParseIP(strings.TrimSpace(host))
}

type staticAddrEntry struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Disabled bool   `json:"disabled"`
}

func defaultLoadAddressLists() []staticAddrEntry {
	data, err := os.ReadFile(AddressListsFile)
	if err != nil {
		return nil
	}
	var entries []staticAddrEntry
	_ = json.Unmarshal(data, &entries)
	return entries
}

// isEntryNone checks if an entry represents NONE or empty
func isEntryNone(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || strings.EqualFold(s, "NONE") || s == "-"
}

// isEntryAll checks if an entry represents ALL or wildcard
func isEntryAll(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || strings.EqualFold(s, "ALL") || s == "*"
}

// matchIPOrCIDROrList checks whether clientIP matches an individual entry (IP, CIDR, or Address List).
func matchIPOrCIDROrList(clientIP net.IP, entry string) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" || isEntryNone(entry) {
		return false
	}
	if isEntryAll(entry) {
		return true
	}

	// 1. Check if entry is CIDR
	if _, ipnet, err := net.ParseCIDR(entry); err == nil {
		return ipnet.Contains(clientIP)
	}

	// 2. Check if entry is direct IP
	if ip := net.ParseIP(entry); ip != nil {
		return ip.Equal(clientIP)
	}

	// 3. Treat entry as an Address List name
	entries := addressListLoader()
	for _, e := range entries {
		if e.Disabled {
			continue
		}
		if strings.EqualFold(e.Name, entry) {
			if _, ipnet, err := net.ParseCIDR(e.Address); err == nil {
				if ipnet.Contains(clientIP) {
					return true
				}
			} else if ip := net.ParseIP(e.Address); ip != nil {
				if ip.Equal(clientIP) {
					return true
				}
			}
		}
	}

	// 4. Fallback check ipset dt_al_<entry> if command exists
	token := strings.ToLower(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			return r
		}
		return '_'
	}, entry))
	if out, err := exec.Command("ipset", "test", "dt_al_"+token, clientIP.String()).CombinedOutput(); err == nil && strings.Contains(string(out), "is in set") {
		return true
	}

	return false
}

// loadCountrySubnets reads and caches CIDRs for a given country code
func loadCountrySubnets(code string) []*net.IPNet {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" || code == "NONE" || code == "ALL" {
		return nil
	}

	geoCacheMu.RLock()
	nets, ok := geoCache[code]
	geoCacheMu.RUnlock()
	if ok {
		return nets
	}

	geoCacheMu.Lock()
	defer geoCacheMu.Unlock()
	// Double check
	if nets, ok := geoCache[code]; ok {
		return nets
	}

	zonePath := filepath.Join(GeoIPZonesDir, strings.ToLower(code)+".zone")
	file, err := os.Open(zonePath)
	if err != nil {
		geoCache[code] = nil
		return nil
	}
	defer file.Close()

	var parsed []*net.IPNet
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(line); err == nil {
			parsed = append(parsed, ipnet)
		}
	}
	geoCache[code] = parsed
	return parsed
}

func expandCountryPreset(code string) []string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "EU":
		return []string{"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"}
	case "BALKANS":
		return []string{"GR", "CY", "AL", "BG", "RO", "RS", "MK", "ME", "BA", "HR", "SI", "TR"}
	case "BLOCKLIST", "HIGHRISK":
		return []string{"CN", "RU", "IR", "KP", "BY"}
	default:
		return []string{strings.ToUpper(strings.TrimSpace(code))}
	}
}

// matchCountry checks whether clientIP belongs to the specified country or preset
func matchCountry(clientIP net.IP, countryCode string) bool {
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	if code == "" || isEntryNone(code) {
		return false
	}
	if isEntryAll(code) {
		return true
	}

	targets := expandCountryPreset(code)
	for _, target := range targets {
		// Check zone subnets in memory
		subnets := loadCountrySubnets(target)
		for _, sn := range subnets {
			if sn.Contains(clientIP) {
				return true
			}
		}

		// Fallback to ipset mk_geo_<target>
		if out, err := exec.Command("ipset", "test", "mk_geo_"+target, clientIP.String()).CombinedOutput(); err == nil && strings.Contains(string(out), "is in set") {
			return true
		}
	}

	return false
}

// CheckRuleAccess evaluates whether the incoming request is allowed according to the rule's
// Geo-Location and IP Access Control configurations.
// Returns (true, "") if permitted, or (false, reason) if rejected.
func CheckRuleAccess(rule *Rule, r *http.Request) (bool, string) {
	if rule == nil {
		return true, ""
	}

	clientIP := ExtractClientIP(r)
	if clientIP == nil {
		// Could not determine IP; allow by default unless rule strictly enforces whitelist
		return true, ""
	}

	// 1. Check Denied IP Addresses / Address Lists
	var deniedIPs []string
	for _, entry := range rule.DeniedIPAddresses {
		if !isEntryNone(entry) {
			deniedIPs = append(deniedIPs, entry)
		}
	}
	if len(deniedIPs) > 0 {
		for _, entry := range deniedIPs {
			if matchIPOrCIDROrList(clientIP, entry) {
				return false, fmt.Sprintf("Client IP %s matches denied IP address / list (%s)", clientIP.String(), entry)
			}
		}
	}

	// 2. Check Denied Countries
	var deniedCountries []string
	for _, c := range rule.DeniedCountries {
		if !isEntryNone(c) {
			deniedCountries = append(deniedCountries, strings.ToUpper(strings.TrimSpace(c)))
		}
	}
	if len(deniedCountries) > 0 && !clientIP.IsPrivate() && !clientIP.IsLoopback() {
		for _, c := range deniedCountries {
			if matchCountry(clientIP, c) {
				return false, fmt.Sprintf("Client IP %s is located in denied country %s", clientIP.String(), c)
			}
		}
	}

	// 3. Check Allowed IP Addresses / Address Lists
	hasAllowedIPFilter := false
	var allowedIPs []string
	for _, entry := range rule.AllowedIPAddresses {
		if entry = strings.TrimSpace(entry); entry != "" {
			if isEntryAll(entry) {
				hasAllowedIPFilter = false
				break
			}
			hasAllowedIPFilter = true
			allowedIPs = append(allowedIPs, entry)
		}
	}

	matchedAllowedIP := false
	if hasAllowedIPFilter && len(allowedIPs) > 0 {
		for _, entry := range allowedIPs {
			if matchIPOrCIDROrList(clientIP, entry) {
				matchedAllowedIP = true
				break
			}
		}
	} else {
		// Allowed IPs is ALL
		matchedAllowedIP = true
	}

	// 4. Check Allowed Countries
	hasAllowedCountryFilter := false
	var allowedCountries []string
	for _, c := range rule.AllowedCountries {
		if c = strings.TrimSpace(c); c != "" {
			if isEntryAll(c) {
				hasAllowedCountryFilter = false
				break
			}
			hasAllowedCountryFilter = true
			allowedCountries = append(allowedCountries, strings.ToUpper(c))
		}
	}

	matchedAllowedCountry := false
	if hasAllowedCountryFilter && len(allowedCountries) > 0 {
		// Local LAN / private IPs are not part of any country GeoIP and should not be locked out
		if clientIP.IsPrivate() || clientIP.IsLoopback() {
			matchedAllowedCountry = true
		} else {
			for _, c := range allowedCountries {
				if matchCountry(clientIP, c) {
					matchedAllowedCountry = true
					break
				}
			}
		}
	} else {
		// Allowed Countries is ALL
		matchedAllowedCountry = true
	}

	// Evaluation logic:
	// If both filters are active (e.g. Allowed IP list AND Allowed Countries list specified):
	// A client matches if it satisfies either the specific Allowed IP/List OR the Allowed Country.
	// (e.g. Allowing LAN subnet 192.168.1.0/24 OR traffic from Greece GR).
	if hasAllowedIPFilter && hasAllowedCountryFilter {
		if !matchedAllowedIP && !matchedAllowedCountry {
			return false, fmt.Sprintf("Client IP %s is not in allowed IP list or allowed countries", clientIP.String())
		}
		return true, ""
	}

	if hasAllowedIPFilter && !matchedAllowedIP {
		return false, fmt.Sprintf("Client IP %s is not in allowed IP list", clientIP.String())
	}

	if hasAllowedCountryFilter && !matchedAllowedCountry {
		return false, fmt.Sprintf("Client IP %s is not located in any allowed country", clientIP.String())
	}

	return true, ""
}
