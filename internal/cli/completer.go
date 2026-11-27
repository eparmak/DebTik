package cli

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// TerminalWriter is an interface satisfied by *terminal.Terminal and mock terminals.
type TerminalWriter interface {
	Write(buf []byte) (n int, err error)
}

// Node represents a command or subsection in the CLI hierarchy.
type Node struct {
	Name        string
	Aliases     []string
	Description string
	Children    []*Node
	Dynamic     func() []string
}

// AddChild appends a child node to this node and returns the child.
func (n *Node) AddChild(child *Node) *Node {
	n.Children = append(n.Children, child)
	return child
}

// FindChild searches for a child matching token by Name, Aliases, or unique prefix.
func (n *Node) FindChild(token string) *Node {
	token = strings.ToLower(token)
	// 1. Exact Name match
	for _, ch := range n.Children {
		if strings.ToLower(ch.Name) == token {
			return ch
		}
	}
	// 2. Exact Aliases match
	for _, ch := range n.Children {
		for _, a := range ch.Aliases {
			if strings.ToLower(a) == token {
				return ch
			}
		}
	}
	// 3. Unique prefix match among children (excluding parameters ending in '=')
	var match *Node
	for _, ch := range n.Children {
		if !strings.HasSuffix(ch.Name, "=") && strings.HasPrefix(strings.ToLower(ch.Name), token) {
			if match != nil {
				return nil // Ambiguous
			}
			match = ch
		}
	}
	return match
}

// Completer manages tab-completion state and double-tab candidate listing.
type Completer struct {
	term        TerminalWriter
	executor    *Executor
	root        *Node
	termWidth   int
	mu          sync.Mutex
	lastTabTime time.Time
	lastTabLine string
	lastTabPos  int
}

// NewCompleter creates and initializes a Completer with the full command tree.
func NewCompleter(term TerminalWriter, executor *Executor) *Completer {
	c := &Completer{
		term:      term,
		executor:  executor,
		termWidth: 80,
	}
	c.root = c.buildCommandTree()
	return c
}

// SetWidth sets the terminal width for candidate column formatting.
func (c *Completer) SetWidth(w int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w > 20 {
		c.termWidth = w
	}
}

// Callback is the AutoCompleteCallback for golang.org/x/term.Terminal.
func (c *Completer) Callback(line string, pos int, key rune) (newLine string, newPos int, ok bool) {
	if key != '\t' {
		return "", 0, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	candidates, prefixBeforeWord, currentWord, isParamVal, paramPrefix := c.getCompletions(line, pos)
	if len(candidates) == 0 {
		// Nothing to complete
		c.lastTabTime = time.Time{}
		c.lastTabLine = ""
		c.lastTabPos = 0
		return "", 0, false
	}

	suffix := ""
	if pos < len(line) {
		suffix = line[pos:]
	}

	// Single match: complete it immediately!
	if len(candidates) == 1 {
		c.lastTabTime = time.Time{}
		c.lastTabLine = ""
		c.lastTabPos = 0

		match := candidates[0]
		completedToken := match
		if isParamVal {
			completedToken = paramPrefix + match + " "
		} else if strings.HasSuffix(match, "=") {
			// Parameter key, e.g. "address=" -> no trailing space
			completedToken = match
		} else {
			completedToken = match + " "
		}

		newLine = prefixBeforeWord + completedToken + suffix
		newPos = len(prefixBeforeWord) + len(completedToken)
		return newLine, newPos, true
	}

	// Multiple candidates: find Longest Common Prefix (LCP)
	lcp := longestCommonPrefix(candidates)
	targetWord := currentWord
	if isParamVal {
		targetWord = currentWord[len(paramPrefix):]
	}

	// If LCP can extend the current input, expand it
	if len(lcp) > len(targetWord) {
		extendedToken := lcp
		if isParamVal {
			extendedToken = paramPrefix + lcp
		}
		newLine = prefixBeforeWord + extendedToken + suffix
		newPos = len(prefixBeforeWord) + len(extendedToken)

		// Record tab state so an immediate second tab shows remaining options
		c.lastTabTime = time.Now()
		c.lastTabLine = newLine
		c.lastTabPos = newPos
		return newLine, newPos, true
	}

	// LCP cannot extend input further: check for 2nd Tab (within 1000ms)
	isSecondTab := time.Since(c.lastTabTime) <= 1000*time.Millisecond &&
		c.lastTabLine == line &&
		c.lastTabPos == pos

	if !isSecondTab {
		// 1st Tab: Record state and wait for potential 2nd Tab
		c.lastTabTime = time.Now()
		c.lastTabLine = line
		c.lastTabPos = pos
		return line, pos, true
	}

	// 2nd Tab: DISPLAY ALL CANDIDATES!
	c.lastTabTime = time.Time{}
	c.lastTabLine = ""
	c.lastTabPos = 0

	if c.term != nil {
		formatted := c.formatCandidates(candidates)
		_, _ = c.term.Write([]byte(formatted))
	}

	return line, pos, true
}

// getCompletions computes the candidate completions for the current cursor context.
func (c *Completer) getCompletions(line string, pos int) (candidates []string, prefixBeforeWord string, currentWord string, isParamVal bool, paramPrefix string) {
	if pos > len(line) {
		pos = len(line)
	}
	input := line[:pos]

	lastSpace := strings.LastIndexAny(input, " \t")
	if lastSpace == -1 {
		// Single word so far (or empty)
		if strings.HasPrefix(input, "/") {
			prefixBeforeWord = "/"
			currentWord = input[1:]
		} else {
			prefixBeforeWord = ""
			currentWord = input
		}
	} else {
		prefixBeforeWord = input[:lastSpace+1]
		currentWord = input[lastSpace+1:]
	}

	// Parse preceding words to navigate tree
	rawPrefix := strings.TrimSpace(prefixBeforeWord)
	hasSlash := strings.HasPrefix(rawPrefix, "/")
	if hasSlash {
		rawPrefix = strings.TrimPrefix(rawPrefix, "/")
	}

	var precedingTokens []string
	if rawPrefix != "" {
		precedingTokens = strings.Fields(rawPrefix)
	}

	// Traverse tree to find current node and track used parameter keys
	currNode := c.root
	usedParams := make(map[string]bool)

	for _, token := range precedingTokens {
		if idx := strings.Index(token, "="); idx != -1 {
			// Parameter key=value, stay at current node
			key := strings.ToLower(token[:idx+1])
			usedParams[key] = true
			continue
		}
		next := currNode.FindChild(token)
		if next != nil {
			currNode = next
		}
	}

	// Check if user is typing a parameter value (e.g. "interface=eth" or "role=")
	if idx := strings.Index(currentWord, "="); idx != -1 {
		paramKey := strings.ToLower(currentWord[:idx+1])
		paramVal := strings.ToLower(currentWord[idx+1:])
		paramChild := currNode.FindChild(paramKey)
		if paramChild != nil && paramChild.Dynamic != nil {
			isParamVal = true
			paramPrefix = currentWord[:idx+1]
			for _, val := range paramChild.Dynamic() {
				if strings.HasPrefix(strings.ToLower(val), paramVal) {
					candidates = append(candidates, val)
				}
			}
			sort.Strings(candidates)
			return
		}
	}

	// Gather child commands and parameters
	search := strings.ToLower(currentWord)
	for _, ch := range currNode.Children {
		nameLower := strings.ToLower(ch.Name)
		if strings.HasSuffix(nameLower, "=") {
			if usedParams[nameLower] {
				continue // parameter already provided
			}
		}
		if strings.HasPrefix(nameLower, search) {
			candidates = append(candidates, ch.Name)
		}
	}

	// Check if current node has dynamic positional choices (e.g. interface names or service names)
	if currNode.Dynamic != nil {
		for _, dyn := range currNode.Dynamic() {
			if strings.HasPrefix(strings.ToLower(dyn), search) {
				candidates = append(candidates, dyn)
			}
		}
	}

	// Deduplicate and sort
	candidates = uniqueStrings(candidates)
	sort.Strings(candidates)
	return
}

func (c *Completer) formatCandidates(candidates []string) string {
	if len(candidates) == 0 {
		return ""
	}

	termWidth := c.termWidth
	if termWidth < 40 {
		termWidth = 80
	}

	maxLen := 0
	for _, cand := range candidates {
		if len(cand) > maxLen {
			maxLen = len(cand)
		}
	}

	colWidth := maxLen + 3
	if colWidth < 10 {
		colWidth = 10
	}

	numCols := (termWidth - 4) / colWidth
	if numCols < 1 {
		numCols = 1
	}
	if numCols > len(candidates) {
		numCols = len(candidates)
	}

	numRows := (len(candidates) + numCols - 1) / numCols

	var sb strings.Builder
	sb.WriteString("\n")

	for r := 0; r < numRows; r++ {
		sb.WriteString("  ")
		for col := 0; col < numCols; col++ {
			idx := col*numRows + r
			if idx < len(candidates) {
				cand := candidates[idx]
				colored := colorizeCandidate(cand)
				sb.WriteString(colored)
				if col < numCols-1 && (col+1)*numRows+r < len(candidates) {
					pad := colWidth - len(cand)
					if pad > 0 {
						sb.WriteString(strings.Repeat(" ", pad))
					}
				}
			}
		}
		sb.WriteString("\n")
	}

	return sb.String()
}

func colorizeCandidate(s string) string {
	if strings.HasSuffix(s, "=") {
		return ColorYellow + s + ColorReset
	}
	switch s {
	case "print", "add", "remove", "enable", "disable", "set", "reboot", "flush", "renew", "release", "connect", "disconnect", "status", "move", "make-static", "sync", "update-feeds", "save", "load":
		return ColorGreen + s + ColorReset
	case "interface", "ip", "routing", "tool", "log", "user", "system", "certificate", "certificates", "ppp",
		"vlan", "bridge", "bonding", "bond", "wireguard", "nordvpn", "eoip", "vxlan", "vrrp", "pppoe-client", "l2tp-server", "pptp-server", "pppoe-server",
		"profile", "secret", "active",
		"address", "route", "dhcp-client", "dhcp-server", "dns", "firewall", "service", "reverse-proxy", "sdwan", "sd-wan", "webfilter", "wf", "member", "members",
		"filter", "nat", "mangle", "address-list", "bgp", "ospf", "port", "peers", "lease", "network", "option", "options", "policy", "policies", "category", "categories", "cache", "static", "rule", "table", "instance", "area", "neighbor", "resource", "identity", "backup":
		return ColorCyan + s + ColorReset
	case "www", "www-ssl", "ssh", "telnet", "web", "web-ssl":
		return ColorMagenta + s + ColorReset
	default:
		return ColorWhite + s + ColorReset
	}
}

func longestCommonPrefix(strs []string) string {
	if len(strs) == 0 {
		return ""
	}
	prefix := strs[0]
	for _, s := range strs[1:] {
		for !strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix)) {
			if len(prefix) == 0 {
				return ""
			}
			prefix = prefix[:len(prefix)-1]
		}
	}
	return prefix
}

func uniqueStrings(slice []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range slice {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// buildCommandTree creates the full tree of commands, subsections, actions, parameters, and dynamic providers.
func (c *Completer) buildCommandTree() *Node {
	root := &Node{Name: "root"}

	// Helper for dynamic interfaces
	dynInterfaces := func() []string {
		if c.executor != nil && c.executor.netMgr != nil {
			ifaces, err := c.executor.netMgr.ListInterfaces()
			if err == nil {
				var names []string
				for _, iface := range ifaces {
					names = append(names, iface.Name)
				}
				return names
			}
		}
		return []string{"eth0", "eth1", "lo"}
	}

	// Helper for services
	dynServices := func() []string {
		if c.executor != nil && c.executor.servicesMgr != nil {
			var names []string
			for _, s := range c.executor.servicesMgr.ListServices() {
				names = append(names, s.Name)
			}
			return names
		}
		return []string{"www", "www-ssl", "telnet", "ssh"}
	}

	// Helper for certificates
	dynCertificates := func() []string {
		if c.executor != nil && c.executor.certMgr != nil {
			var names []string
			for _, cert := range c.executor.certMgr.ListCertificates() {
				names = append(names, cert.Name)
			}
			return names
		}
		return nil
	}

	dynCAs := func() []string {
		if c.executor != nil && c.executor.certMgr != nil {
			var names []string
			for _, cert := range c.executor.certMgr.ListCertificates() {
				if cert.IsCA {
					names = append(names, cert.Name)
				}
			}
			return names
		}
		return nil
	}

	dynSDWANGroups := func() []string {
		if c.executor != nil && c.executor.sdwanMgr != nil {
			var names []string
			for _, g := range c.executor.sdwanMgr.List() {
				names = append(names, g.Name)
			}
			return names
		}
		return nil
	}

	dynBondingInterfaces := func() []string {
		if c.executor != nil && c.executor.bondMgr != nil {
			var names []string
			if bonds, err := c.executor.bondMgr.ListBonds(); err == nil {
				for _, b := range bonds {
					names = append(names, b.Name)
				}
			}
			return names
		}
		return nil
	}

	dynWebFilterCategories := func() []string {
		if c.executor != nil && c.executor.webfilterMgr != nil {
			var names []string
			for _, cat := range c.executor.webfilterMgr.GetStatus().Categories {
				names = append(names, cat.ID)
			}
			return names
		}
		return []string{"adult", "gambling", "malware", "social_media", "streaming"}
	}

	dynWebFilterPolicies := func() []string {
		if c.executor != nil && c.executor.webfilterMgr != nil {
			var names []string
			for _, p := range c.executor.webfilterMgr.ListPolicies() {
				names = append(names, p.Name)
			}
			return names
		}
		return nil
	}

	// Common standard actions
	addPrint := func(n *Node) {
		n.AddChild(&Node{Name: "print", Aliases: []string{"pr", "show", "list"}})
	}
	addRemove := func(n *Node) {
		n.AddChild(&Node{Name: "remove", Aliases: []string{"rem", "delete"}})
	}
	addEnableDisable := func(n *Node) {
		n.AddChild(&Node{Name: "enable"})
		n.AddChild(&Node{Name: "disable"})
	}

	// 1. /interface
	ifaceNode := root.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces"}})
	ifaceNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})
	addPrint(ifaceNode)
	ifaceNode.AddChild(&Node{Name: "enable", Dynamic: dynInterfaces})
	ifaceNode.AddChild(&Node{Name: "disable", Dynamic: dynInterfaces})
	ifaceSet := ifaceNode.AddChild(&Node{Name: "set", Dynamic: dynInterfaces})
	ifaceSet.AddChild(&Node{Name: "mtu="})

	// /interface vlan
	vlanNode := ifaceNode.AddChild(&Node{Name: "vlan", Aliases: []string{"vlans"}})
	addPrint(vlanNode)
	addRemove(vlanNode)
	vlanAdd := vlanNode.AddChild(&Node{Name: "add"})
	vlanAdd.AddChild(&Node{Name: "name="})
	vlanAdd.AddChild(&Node{Name: "vlan-id="})
	vlanAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})

	// /interface bridge
	bridgeNode := ifaceNode.AddChild(&Node{Name: "bridge", Aliases: []string{"bridges"}})
	addPrint(bridgeNode)
	addRemove(bridgeNode)
	addEnableDisable(bridgeNode)
	bridgeAdd := bridgeNode.AddChild(&Node{Name: "add"})
	bridgeAdd.AddChild(&Node{Name: "name="})

	// /interface bridge port
	bridgePortNode := bridgeNode.AddChild(&Node{Name: "port", Aliases: []string{"ports"}})
	addPrint(bridgePortNode)
	addRemove(bridgePortNode)
	addEnableDisable(bridgePortNode)
	bridgePortAdd := bridgePortNode.AddChild(&Node{Name: "add"})
	bridgePortAdd.AddChild(&Node{Name: "bridge="})
	bridgePortAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	bridgePortAdd.AddChild(&Node{Name: "pvid="})

	// /interface bonding
	bondNode := ifaceNode.AddChild(&Node{Name: "bonding", Aliases: []string{"bond", "bonds"}})
	addPrint(bondNode)
	addRemove(bondNode)
	addEnableDisable(bondNode)
	bondAdd := bondNode.AddChild(&Node{Name: "add"})
	bondAdd.AddChild(&Node{Name: "name="})
	bondAdd.AddChild(&Node{Name: "mode=", Dynamic: func() []string {
		return []string{"802.3ad", "balance-rr", "active-backup", "balance-xor", "broadcast", "balance-tlb", "balance-alb"}
	}})
	bondAdd.AddChild(&Node{Name: "slaves="})
	bondAdd.AddChild(&Node{Name: "primary="})
	bondAdd.AddChild(&Node{Name: "lacp-rate=", Dynamic: func() []string { return []string{"slow", "fast"} }})
	bondAdd.AddChild(&Node{Name: "hash-policy=", Dynamic: func() []string { return []string{"layer2", "layer2+3", "layer3+4", "encap2+3", "encap3+4"} }})
	bondAdd.AddChild(&Node{Name: "miimon="})
	bondAdd.AddChild(&Node{Name: "mtu="})
	bondAdd.AddChild(&Node{Name: "comment="})

	bondSet := bondNode.AddChild(&Node{Name: "set", Dynamic: dynBondingInterfaces})
	bondSet.AddChild(&Node{Name: "mode=", Dynamic: func() []string {
		return []string{"802.3ad", "balance-rr", "active-backup", "balance-xor", "broadcast", "balance-tlb", "balance-alb"}
	}})
	bondSet.AddChild(&Node{Name: "slaves="})
	bondSet.AddChild(&Node{Name: "primary="})
	bondSet.AddChild(&Node{Name: "lacp-rate=", Dynamic: func() []string { return []string{"slow", "fast"} }})
	bondSet.AddChild(&Node{Name: "hash-policy=", Dynamic: func() []string { return []string{"layer2", "layer2+3", "layer3+4", "encap2+3", "encap3+4"} }})
	bondSet.AddChild(&Node{Name: "miimon="})
	bondSet.AddChild(&Node{Name: "mtu="})
	bondSet.AddChild(&Node{Name: "comment="})

	root.AddChild(bondNode)

	// /interface nordvpn (and /nordvpn)
	nvpnNode := ifaceNode.AddChild(&Node{Name: "nordvpn"})
	addPrint(nvpnNode)
	addRemove(nvpnNode)
	addEnableDisable(nvpnNode)
	nvpnNode.AddChild(&Node{Name: "connect"})
	nvpnNode.AddChild(&Node{Name: "disconnect"})
	nvpnNode.AddChild(&Node{Name: "reconnect"})
	nvpnNode.AddChild(&Node{Name: "public-ip"})
	nvpnAdd := nvpnNode.AddChild(&Node{Name: "add"})
	nvpnAdd.AddChild(&Node{Name: "name="})
	nvpnAdd.AddChild(&Node{Name: "account="})
	nvpnAdd.AddChild(&Node{Name: "country="})
	nvpnAdd.AddChild(&Node{Name: "city="})
	nvpnAdd.AddChild(&Node{Name: "group=", Dynamic: func() []string { return []string{"standard", "p2p", "double_vpn", "onion_over_vpn", "obfuscated", "dedicated_ip"} }})
	nvpnAdd.AddChild(&Node{Name: "routing-mode=", Dynamic: func() []string { return []string{"policy", "default", "table_only"} }})
	nvpnAdd.AddChild(&Node{Name: "src-address="})
	nvpnAdd.AddChild(&Node{Name: "bypass="})
	nvpnAdd.AddChild(&Node{Name: "auto-nat=", Dynamic: func() []string { return []string{"yes", "no"} }})
	nvpnAdd.AddChild(&Node{Name: "kill-switch=", Dynamic: func() []string { return []string{"yes", "no"} }})
	nvpnAdd.AddChild(&Node{Name: "nord-dns=", Dynamic: func() []string { return []string{"yes", "no"} }})
	nvpnAdd.AddChild(&Node{Name: "auto-failover=", Dynamic: func() []string { return []string{"yes", "no"} }})
	nvpnAcc := nvpnNode.AddChild(&Node{Name: "account", Aliases: []string{"accounts"}})
	addPrint(nvpnAcc)
	addRemove(nvpnAcc)
	nvpnAcc.AddChild(&Node{Name: "sync"})
	nvpnAccAdd := nvpnAcc.AddChild(&Node{Name: "add"})
	nvpnAccAdd.AddChild(&Node{Name: "name="})
	nvpnAccAdd.AddChild(&Node{Name: "token="})
	nvpnAccAdd.AddChild(&Node{Name: "private-key="})
	nvpnSrv := nvpnNode.AddChild(&Node{Name: "servers", Aliases: []string{"server"}})
	nvpnSrv.AddChild(&Node{Name: "country="})
	nvpnSrv.AddChild(&Node{Name: "group="})
	nvpnSrv.AddChild(&Node{Name: "limit="})
	nvpnNode.AddChild(&Node{Name: "countries"})
	root.AddChild(nvpnNode)

	// /interface wireguard
	wgNode := ifaceNode.AddChild(&Node{Name: "wireguard", Aliases: []string{"wg"}})
	addPrint(wgNode)
	addRemove(wgNode)
	addEnableDisable(wgNode)
	wgAdd := wgNode.AddChild(&Node{Name: "add"})
	wgAdd.AddChild(&Node{Name: "name="})
	wgAdd.AddChild(&Node{Name: "listen-port="})
	wgAdd.AddChild(&Node{Name: "private-key="})

	// /interface wireguard peers
	wgPeers := wgNode.AddChild(&Node{Name: "peers", Aliases: []string{"peer"}})
	addPrint(wgPeers)
	addRemove(wgPeers)
	wgPeersAdd := wgPeers.AddChild(&Node{Name: "add"})
	wgPeersAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	wgPeersAdd.AddChild(&Node{Name: "public-key="})
	wgPeersAdd.AddChild(&Node{Name: "allowed-address="})
	wgPeersAdd.AddChild(&Node{Name: "endpoint-address="})
	wgPeersAdd.AddChild(&Node{Name: "endpoint-port="})
	wgPeersAdd.AddChild(&Node{Name: "responder=", Children: []*Node{{Name: "yes"}, {Name: "no"}}})

	// /interface aerotun
	aero := ifaceNode.AddChild(&Node{Name: "aerotun"})
	names := func() []string {
		if c.executor.vpnMgr == nil || c.executor.vpnMgr.AeroTUN == nil {
			return nil
		}
		var out []string
		for _, inst := range c.executor.vpnMgr.AeroTUN.List() {
			out = append(out, inst.Name)
		}
		return out
	}
	aero.AddChild(&Node{Name: "print"}).AddChild(&Node{Name: "detail="})
	aero.AddChild(&Node{Name: "genkey"})
	for _, action := range []string{"add", "set", "remove", "enable", "disable", "start", "stop"} {
		n := aero.AddChild(&Node{Name: action, Dynamic: names})
		if action == "add" || action == "set" {
			for _, param := range []string{"name=", "protocol=", "mode=", "listen-port=", "endpoint=", "local-address=", "peer-address=", "peer-public-key=", "allowed-ips=", "psk=", "mtu=", "disabled=", "compression=", "default-route=", "comment="} {
				n.AddChild(&Node{Name: param})
			}
		}
	}

	// /interface eoip
	eoipNode := ifaceNode.AddChild(&Node{Name: "eoip"})
	addPrint(eoipNode)
	addRemove(eoipNode)
	addEnableDisable(eoipNode)
	eoipAdd := eoipNode.AddChild(&Node{Name: "add"})
	eoipAdd.AddChild(&Node{Name: "name="})
	eoipAdd.AddChild(&Node{Name: "remote-ip="})
	eoipAdd.AddChild(&Node{Name: "tunnel-id="})

	// /interface vxlan
	vxlanNode := ifaceNode.AddChild(&Node{Name: "vxlan"})
	addPrint(vxlanNode)
	addRemove(vxlanNode)
	addEnableDisable(vxlanNode)
	vxlanAdd := vxlanNode.AddChild(&Node{Name: "add"})
	for _, p := range []string{"name=", "vni=", "port=", "mtu=", "mac-address=", "local-address=", "remote-address=", "group=", "interface=", "learning=", "comment="} {
		vxlanAdd.AddChild(&Node{Name: p})
	}
	vxlanSet := vxlanNode.AddChild(&Node{Name: "set"})
	for _, p := range []string{"name=", "vni=", "port=", "mtu=", "mac-address=", "local-address=", "remote-address=", "group=", "interface=", "comment="} {
		vxlanSet.AddChild(&Node{Name: p})
	}
	vtepsNode := vxlanNode.AddChild(&Node{Name: "vteps"})
	addPrint(vtepsNode)
	addRemove(vtepsNode)
	vtepsAdd := vtepsNode.AddChild(&Node{Name: "add"})
	vtepsAdd.AddChild(&Node{Name: "interface="})
	vtepsAdd.AddChild(&Node{Name: "remote-ip="})
	vtepsAdd.AddChild(&Node{Name: "port="})
	vtepsAdd.AddChild(&Node{Name: "comment="})

	// /interface vrrp
	vrrpNode := ifaceNode.AddChild(&Node{Name: "vrrp"})
	addPrint(vrrpNode)
	addRemove(vrrpNode)
	addEnableDisable(vrrpNode)
	vrrpAdd := vrrpNode.AddChild(&Node{Name: "add"})
	vrrpAdd.AddChild(&Node{Name: "name="})
	vrrpAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	vrrpAdd.AddChild(&Node{Name: "vrid="})
	vrrpAdd.AddChild(&Node{Name: "priority="})

	// /interface pppoe-client
	pppoeNode := ifaceNode.AddChild(&Node{Name: "pppoe-client"})
	addPrint(pppoeNode)
	addRemove(pppoeNode)
	pppoeNode.AddChild(&Node{Name: "connect"})
	pppoeNode.AddChild(&Node{Name: "disconnect"})
	pppoeAdd := pppoeNode.AddChild(&Node{Name: "add"})
	pppoeAdd.AddChild(&Node{Name: "name="})
	pppoeAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	pppoeAdd.AddChild(&Node{Name: "user="})
	pppoeAdd.AddChild(&Node{Name: "password="})

	// /interface l2tp-server
	l2tpNode := ifaceNode.AddChild(&Node{Name: "l2tp-server"})
	addPrint(l2tpNode)
	l2tpSet := l2tpNode.AddChild(&Node{Name: "set"})
	l2tpSet.AddChild(&Node{Name: "enabled="})
	l2tpSet.AddChild(&Node{Name: "port="})
	l2tpSet.AddChild(&Node{Name: "default-profile="})
	l2tpSet.AddChild(&Node{Name: "use-ipsec="})
	l2tpSet.AddChild(&Node{Name: "ipsec-secret="})
	l2tpSrv := l2tpNode.AddChild(&Node{Name: "server"})
	addPrint(l2tpSrv)
	l2tpSrvSet := l2tpSrv.AddChild(&Node{Name: "set"})
	l2tpSrvSet.AddChild(&Node{Name: "enabled="})
	l2tpSrvSet.AddChild(&Node{Name: "port="})
	l2tpSrvSet.AddChild(&Node{Name: "default-profile="})
	l2tpSrvSet.AddChild(&Node{Name: "use-ipsec="})
	l2tpSrvSet.AddChild(&Node{Name: "ipsec-secret="})

	// /interface pptp-server
	pptpNode := ifaceNode.AddChild(&Node{Name: "pptp-server"})
	addPrint(pptpNode)
	pptpSet := pptpNode.AddChild(&Node{Name: "set"})
	pptpSet.AddChild(&Node{Name: "enabled="})
	pptpSet.AddChild(&Node{Name: "port="})
	pptpSet.AddChild(&Node{Name: "default-profile="})
	pptpSet.AddChild(&Node{Name: "require-mppe="})
	pptpSrv := pptpNode.AddChild(&Node{Name: "server"})
	addPrint(pptpSrv)
	pptpSrvSet := pptpSrv.AddChild(&Node{Name: "set"})
	pptpSrvSet.AddChild(&Node{Name: "enabled="})
	pptpSrvSet.AddChild(&Node{Name: "port="})
	pptpSrvSet.AddChild(&Node{Name: "default-profile="})
	pptpSrvSet.AddChild(&Node{Name: "require-mppe="})

	// /interface pppoe-server
	pppoeSrvNode := ifaceNode.AddChild(&Node{Name: "pppoe-server"})
	addPrint(pppoeSrvNode)
	pppoeSrvSet := pppoeSrvNode.AddChild(&Node{Name: "set"})
	pppoeSrvSet.AddChild(&Node{Name: "enabled="})
	pppoeSrvSet.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	pppoeSrvSet.AddChild(&Node{Name: "default-profile="})
	pppoeSrvSet.AddChild(&Node{Name: "service-name="})
	pppoeSrvSet.AddChild(&Node{Name: "one-session-per-host="})
	pppoeSrvSub := pppoeSrvNode.AddChild(&Node{Name: "server"})
	addPrint(pppoeSrvSub)
	pppoeSrvSubSet := pppoeSrvSub.AddChild(&Node{Name: "set"})
	pppoeSrvSubSet.AddChild(&Node{Name: "enabled="})
	pppoeSrvSubSet.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	pppoeSrvSubSet.AddChild(&Node{Name: "default-profile="})
	pppoeSrvSubSet.AddChild(&Node{Name: "service-name="})
	pppoeSrvSubSet.AddChild(&Node{Name: "one-session-per-host="})

	// /ppp
	pppNode := root.AddChild(&Node{Name: "ppp"})
	pppNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})

	// /ppp profile
	profNode := pppNode.AddChild(&Node{Name: "profile"})
	addPrint(profNode)
	addRemove(profNode)
	profAdd := profNode.AddChild(&Node{Name: "add"})
	profAdd.AddChild(&Node{Name: "name="})
	profAdd.AddChild(&Node{Name: "local-address="})
	profAdd.AddChild(&Node{Name: "remote-address="})
	profAdd.AddChild(&Node{Name: "dns-server="})
	profAdd.AddChild(&Node{Name: "use-encryption="})
	profAdd.AddChild(&Node{Name: "only-one="})
	profAdd.AddChild(&Node{Name: "comment="})
	profSet := profNode.AddChild(&Node{Name: "set"})
	profSet.AddChild(&Node{Name: "local-address="})
	profSet.AddChild(&Node{Name: "remote-address="})
	profSet.AddChild(&Node{Name: "dns-server="})
	profSet.AddChild(&Node{Name: "use-encryption="})
	profSet.AddChild(&Node{Name: "only-one="})
	profSet.AddChild(&Node{Name: "comment="})

	// /ppp secret
	secretNode := pppNode.AddChild(&Node{Name: "secret"})
	addPrint(secretNode)
	addRemove(secretNode)
	addEnableDisable(secretNode)
	secAdd := secretNode.AddChild(&Node{Name: "add"})
	secAdd.AddChild(&Node{Name: "name="})
	secAdd.AddChild(&Node{Name: "password="})
	secAdd.AddChild(&Node{Name: "profile="})
	secAdd.AddChild(&Node{Name: "service="})
	secAdd.AddChild(&Node{Name: "local-address="})
	secAdd.AddChild(&Node{Name: "remote-address="})
	secAdd.AddChild(&Node{Name: "caller-id="})
	secAdd.AddChild(&Node{Name: "comment="})
	secSet := secretNode.AddChild(&Node{Name: "set"})
	secSet.AddChild(&Node{Name: "password="})
	secSet.AddChild(&Node{Name: "profile="})
	secSet.AddChild(&Node{Name: "service="})
	secSet.AddChild(&Node{Name: "local-address="})
	secSet.AddChild(&Node{Name: "remote-address="})
	secSet.AddChild(&Node{Name: "caller-id="})
	secSet.AddChild(&Node{Name: "comment="})
	secSet.AddChild(&Node{Name: "disabled="})

	// /ppp active
	actNode := pppNode.AddChild(&Node{Name: "active"})
	addPrint(actNode)
	addRemove(actNode)

	// 2. /ip
	ipNode := root.AddChild(&Node{Name: "ip"})
	ipNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})

	// /ip address
	ipAddrNode := ipNode.AddChild(&Node{Name: "address", Aliases: []string{"addr"}})
	ipAddrNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})
	addPrint(ipAddrNode)
	addRemove(ipAddrNode)
	ipAddrAdd := ipAddrNode.AddChild(&Node{Name: "add"})
	ipAddrAdd.AddChild(&Node{Name: "address="})
	ipAddrAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	ipAddrAdd.AddChild(&Node{Name: "network="})

	// /ip route
	ipRouteNode := ipNode.AddChild(&Node{Name: "route", Aliases: []string{"routes"}})
	ipRouteNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})
	addPrint(ipRouteNode)
	addRemove(ipRouteNode)
	addEnableDisable(ipRouteNode)
	ipRouteAdd := ipRouteNode.AddChild(&Node{Name: "add"})
	ipRouteAdd.AddChild(&Node{Name: "dst-address="})
	ipRouteAdd.AddChild(&Node{Name: "gateway=", Dynamic: dynInterfaces})
	ipRouteAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	ipRouteAdd.AddChild(&Node{Name: "distance="})

	// /ip route rule
	ipRouteRule := ipRouteNode.AddChild(&Node{Name: "rule", Aliases: []string{"rules"}})
	addPrint(ipRouteRule)
	addRemove(ipRouteRule)
	ipRouteRuleAdd := ipRouteRule.AddChild(&Node{Name: "add"})
	ipRouteRuleAdd.AddChild(&Node{Name: "src-address="})
	ipRouteRuleAdd.AddChild(&Node{Name: "dst-address="})
	ipRouteRuleAdd.AddChild(&Node{Name: "table="})
	ipRouteRuleAdd.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"lookup", "unreachable", "drop"} }})

	// /ip route table
	ipRouteTable := ipRouteNode.AddChild(&Node{Name: "table", Aliases: []string{"tables"}})
	addPrint(ipRouteTable)
	addRemove(ipRouteTable)
	ipRouteTableAdd := ipRouteTable.AddChild(&Node{Name: "add"})
	ipRouteTableAdd.AddChild(&Node{Name: "name="})
	ipRouteTableAdd.AddChild(&Node{Name: "fib="})

	// /ip dhcp-client
	dhcpCliNode := ipNode.AddChild(&Node{Name: "dhcp-client"})
	addPrint(dhcpCliNode)
	addRemove(dhcpCliNode)
	dhcpCliNode.AddChild(&Node{Name: "renew"})
	dhcpCliNode.AddChild(&Node{Name: "release"})
	dhcpCliAdd := dhcpCliNode.AddChild(&Node{Name: "add"})
	dhcpCliAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	dhcpCliAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip dhcp-server
	dhcpSrvNode := ipNode.AddChild(&Node{Name: "dhcp-server"})
	addPrint(dhcpSrvNode)
	addRemove(dhcpSrvNode)
	addEnableDisable(dhcpSrvNode)
	dhcpSrvAdd := dhcpSrvNode.AddChild(&Node{Name: "add"})
	dhcpSrvAdd.AddChild(&Node{Name: "name="})
	dhcpSrvAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	dhcpSrvAdd.AddChild(&Node{Name: "address-pool="})
	dhcpSrvAdd.AddChild(&Node{Name: "lease-time="})

	// /ip dhcp-server lease
	dhcpLeaseNode := dhcpSrvNode.AddChild(&Node{Name: "lease", Aliases: []string{"leases"}})
	addPrint(dhcpLeaseNode)
	addRemove(dhcpLeaseNode)
	dhcpLeaseAdd := dhcpLeaseNode.AddChild(&Node{Name: "add"})
	dhcpLeaseAdd.AddChild(&Node{Name: "address="})
	dhcpLeaseAdd.AddChild(&Node{Name: "mac-address="})
	dhcpLeaseAdd.AddChild(&Node{Name: "hostname="})
	dhcpLeaseAdd.AddChild(&Node{Name: "comment="})
	dhcpLeaseStatic := dhcpLeaseNode.AddChild(&Node{Name: "make-static", Aliases: []string{"makestatic"}})
	dhcpLeaseStatic.AddChild(&Node{Name: "address="})
	dhcpLeaseStatic.AddChild(&Node{Name: "mac-address="})
	dhcpLeaseStatic.AddChild(&Node{Name: "hostname="})
	dhcpLeaseStatic.AddChild(&Node{Name: "comment="})

	// /ip dhcp-server network
	dhcpNetNode := dhcpSrvNode.AddChild(&Node{Name: "network", Aliases: []string{"networks"}})
	addPrint(dhcpNetNode)
	addRemove(dhcpNetNode)
	dhcpNetAdd := dhcpNetNode.AddChild(&Node{Name: "add"})
	dhcpNetAdd.AddChild(&Node{Name: "address="})
	dhcpNetAdd.AddChild(&Node{Name: "gateway="})
	dhcpNetAdd.AddChild(&Node{Name: "dns-server="})

	// /ip dhcp-server option
	dhcpOptNode := dhcpSrvNode.AddChild(&Node{Name: "option", Aliases: []string{"options"}})
	addPrint(dhcpOptNode)
	addRemove(dhcpOptNode)
	dhcpOptAdd := dhcpOptNode.AddChild(&Node{Name: "add"})
	dhcpOptAdd.AddChild(&Node{Name: "name="})
	dhcpOptAdd.AddChild(&Node{Name: "code="})
	dhcpOptAdd.AddChild(&Node{Name: "value="})

	// /ip dns
	dnsNode := ipNode.AddChild(&Node{Name: "dns"})
	addPrint(dnsNode)
	dnsSet := dnsNode.AddChild(&Node{Name: "set"})
	dnsSet.AddChild(&Node{Name: "servers="})
	dnsSet.AddChild(&Node{Name: "allow-remote-requests=", Dynamic: func() []string { return []string{"yes", "no"} }})

	dnsCache := dnsNode.AddChild(&Node{Name: "cache"})
	addPrint(dnsCache)
	dnsCache.AddChild(&Node{Name: "flush"})

	dnsStatic := dnsNode.AddChild(&Node{Name: "static"})
	addPrint(dnsStatic)
	addRemove(dnsStatic)
	addEnableDisable(dnsStatic)
	dnsStaticAdd := dnsStatic.AddChild(&Node{Name: "add"})
	dnsStaticAdd.AddChild(&Node{Name: "name="})
	dnsStaticAdd.AddChild(&Node{Name: "address="})
	dnsStaticAdd.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"A", "AAAA", "CNAME", "TXT"} }})
	dnsStaticAdd.AddChild(&Node{Name: "ttl="})
	dnsStaticAdd.AddChild(&Node{Name: "comment="})
	dnsStaticAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	dnsStaticSet := dnsStatic.AddChild(&Node{Name: "set"})
	dnsStaticSet.AddChild(&Node{Name: "name="})
	dnsStaticSet.AddChild(&Node{Name: "address="})
	dnsStaticSet.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"A", "AAAA", "CNAME", "TXT"} }})
	dnsStaticSet.AddChild(&Node{Name: "ttl="})
	dnsStaticSet.AddChild(&Node{Name: "comment="})
	dnsStaticSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip firewall
	fwNode := ipNode.AddChild(&Node{Name: "firewall"})
	fwNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})

	// /ip firewall filter
	fwFilter := fwNode.AddChild(&Node{Name: "filter"})
	addPrint(fwFilter)
	addRemove(fwFilter)
	addEnableDisable(fwFilter)
	fwFilter.AddChild(&Node{Name: "move", Children: []*Node{{Name: "destination="}}})
	fwFilterAdd := fwFilter.AddChild(&Node{Name: "add"})
	fwFilterAdd.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"forward", "input", "output"} }})
	fwFilterAdd.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "drop", "reject", "jump", "log", "passthrough"} }})
	fwFilterAdd.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwFilterAdd.AddChild(&Node{Name: "src-address="})
	fwFilterAdd.AddChild(&Node{Name: "dst-address="})
	fwFilterAdd.AddChild(&Node{Name: "src-port="})
	fwFilterAdd.AddChild(&Node{Name: "dst-port="})
	fwFilterAdd.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwFilterAdd.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwFilterAdd.AddChild(&Node{Name: "comment="})
	fwFilterAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwFilterAdd.AddChild(&Node{Name: "log=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwFilterSet := fwFilter.AddChild(&Node{Name: "set"})
	fwFilterSet.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"forward", "input", "output"} }})
	fwFilterSet.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "drop", "reject", "jump", "log", "passthrough"} }})
	fwFilterSet.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwFilterSet.AddChild(&Node{Name: "src-address="})
	fwFilterSet.AddChild(&Node{Name: "dst-address="})
	fwFilterSet.AddChild(&Node{Name: "src-port="})
	fwFilterSet.AddChild(&Node{Name: "dst-port="})
	fwFilterSet.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwFilterSet.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwFilterSet.AddChild(&Node{Name: "comment="})
	fwFilterSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwFilterSet.AddChild(&Node{Name: "log=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip firewall nat
	fwNat := fwNode.AddChild(&Node{Name: "nat"})
	addPrint(fwNat)
	addRemove(fwNat)
	addEnableDisable(fwNat)
	fwNat.AddChild(&Node{Name: "move", Children: []*Node{{Name: "destination="}}})
	fwNatAdd := fwNat.AddChild(&Node{Name: "add"})
	fwNatAdd.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"dstnat", "srcnat"} }})
	fwNatAdd.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "dst-nat", "masquerade", "redirect", "src-nat"} }})
	fwNatAdd.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwNatAdd.AddChild(&Node{Name: "src-address="})
	fwNatAdd.AddChild(&Node{Name: "dst-address="})
	fwNatAdd.AddChild(&Node{Name: "src-port="})
	fwNatAdd.AddChild(&Node{Name: "dst-port="})
	fwNatAdd.AddChild(&Node{Name: "to-addresses="})
	fwNatAdd.AddChild(&Node{Name: "to-ports="})
	fwNatAdd.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwNatAdd.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwNatAdd.AddChild(&Node{Name: "comment="})
	fwNatAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwNatSet := fwNat.AddChild(&Node{Name: "set"})
	fwNatSet.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"dstnat", "srcnat"} }})
	fwNatSet.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "dst-nat", "masquerade", "redirect", "src-nat"} }})
	fwNatSet.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwNatSet.AddChild(&Node{Name: "src-address="})
	fwNatSet.AddChild(&Node{Name: "dst-address="})
	fwNatSet.AddChild(&Node{Name: "src-port="})
	fwNatSet.AddChild(&Node{Name: "dst-port="})
	fwNatSet.AddChild(&Node{Name: "to-addresses="})
	fwNatSet.AddChild(&Node{Name: "to-ports="})
	fwNatSet.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwNatSet.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwNatSet.AddChild(&Node{Name: "comment="})
	fwNatSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip firewall mangle
	fwMangle := fwNode.AddChild(&Node{Name: "mangle"})
	addPrint(fwMangle)
	addRemove(fwMangle)
	addEnableDisable(fwMangle)
	fwMangle.AddChild(&Node{Name: "move", Children: []*Node{{Name: "destination="}}})
	fwMangleAdd := fwMangle.AddChild(&Node{Name: "add"})
	fwMangleAdd.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"forward", "input", "output", "postrouting", "prerouting"} }})
	fwMangleAdd.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "mark-packet", "mark-routing", "mark-connection"} }})
	fwMangleAdd.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwMangleAdd.AddChild(&Node{Name: "src-address="})
	fwMangleAdd.AddChild(&Node{Name: "dst-address="})
	fwMangleAdd.AddChild(&Node{Name: "src-port="})
	fwMangleAdd.AddChild(&Node{Name: "dst-port="})
	fwMangleAdd.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwMangleAdd.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwMangleAdd.AddChild(&Node{Name: "new-routing-mark="})
	fwMangleAdd.AddChild(&Node{Name: "new-packet-mark="})
	fwMangleAdd.AddChild(&Node{Name: "new-connection-mark="})
	fwMangleAdd.AddChild(&Node{Name: "passthrough=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwMangleAdd.AddChild(&Node{Name: "comment="})
	fwMangleAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwMangleSet := fwMangle.AddChild(&Node{Name: "set"})
	fwMangleSet.AddChild(&Node{Name: "chain=", Dynamic: func() []string { return []string{"forward", "input", "output", "postrouting", "prerouting"} }})
	fwMangleSet.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "mark-packet", "mark-routing", "mark-connection"} }})
	fwMangleSet.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"icmp", "tcp", "udp"} }})
	fwMangleSet.AddChild(&Node{Name: "src-address="})
	fwMangleSet.AddChild(&Node{Name: "dst-address="})
	fwMangleSet.AddChild(&Node{Name: "src-port="})
	fwMangleSet.AddChild(&Node{Name: "dst-port="})
	fwMangleSet.AddChild(&Node{Name: "in-interface=", Dynamic: dynInterfaces})
	fwMangleSet.AddChild(&Node{Name: "out-interface=", Dynamic: dynInterfaces})
	fwMangleSet.AddChild(&Node{Name: "new-routing-mark="})
	fwMangleSet.AddChild(&Node{Name: "new-packet-mark="})
	fwMangleSet.AddChild(&Node{Name: "new-connection-mark="})
	fwMangleSet.AddChild(&Node{Name: "passthrough=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwMangleSet.AddChild(&Node{Name: "comment="})
	fwMangleSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip firewall address-list
	fwAddrList := fwNode.AddChild(&Node{Name: "address-list"})
	addPrint(fwAddrList)
	addRemove(fwAddrList)
	addEnableDisable(fwAddrList)
	fwAddrListAdd := fwAddrList.AddChild(&Node{Name: "add"})
	fwAddrListAdd.AddChild(&Node{Name: "list="})
	fwAddrListAdd.AddChild(&Node{Name: "address="})
	fwAddrListAdd.AddChild(&Node{Name: "comment="})
	fwAddrListAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	fwAddrListSet := fwAddrList.AddChild(&Node{Name: "set"})
	fwAddrListSet.AddChild(&Node{Name: "list="})
	fwAddrListSet.AddChild(&Node{Name: "address="})
	fwAddrListSet.AddChild(&Node{Name: "comment="})
	fwAddrListSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// /ip firewall connection
	fwConn := fwNode.AddChild(&Node{Name: "connection", Aliases: []string{"connections"}})
	addPrint(fwConn)

	// /ip service
	serviceNode := ipNode.AddChild(&Node{Name: "service", Aliases: []string{"services"}})
	addPrint(serviceNode)
	serviceNode.AddChild(&Node{Name: "enable", Dynamic: dynServices})
	serviceNode.AddChild(&Node{Name: "disable", Dynamic: dynServices})
	serviceSet := serviceNode.AddChild(&Node{Name: "set", Dynamic: dynServices})
	serviceSet.AddChild(&Node{Name: "port="})
	serviceSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	serviceSet.AddChild(&Node{Name: "certificate=", Dynamic: dynCertificates})

	// /ip sdwan
	sdwanNode := ipNode.AddChild(&Node{Name: "sdwan", Aliases: []string{"sd-wan"}})
	addPrint(sdwanNode)
	sdwanNode.AddChild(&Node{Name: "status"})
	addRemove(sdwanNode)
	addEnableDisable(sdwanNode)

	sdwanAdd := sdwanNode.AddChild(&Node{Name: "add"})
	sdwanAdd.AddChild(&Node{Name: "name="})
	sdwanAdd.AddChild(&Node{Name: "mode=", Dynamic: func() []string {
		return []string{"weighted", "pcc", "lowest-latency", "lowest-loss", "failover"}
	}})
	sdwanAdd.AddChild(&Node{Name: "auto-nat=", Dynamic: func() []string { return []string{"yes", "no"} }})
	sdwanAdd.AddChild(&Node{Name: "probe-interval="})
	sdwanAdd.AddChild(&Node{Name: "comment="})

	sdwanSet := sdwanNode.AddChild(&Node{Name: "set", Dynamic: dynSDWANGroups})
	sdwanSet.AddChild(&Node{Name: "mode=", Dynamic: func() []string {
		return []string{"weighted", "pcc", "lowest-latency", "lowest-loss", "failover"}
	}})
	sdwanSet.AddChild(&Node{Name: "auto-nat=", Dynamic: func() []string { return []string{"yes", "no"} }})
	sdwanSet.AddChild(&Node{Name: "probe-interval="})
	sdwanSet.AddChild(&Node{Name: "comment="})

	// /ip sdwan member
	sdwanMemNode := sdwanNode.AddChild(&Node{Name: "member", Aliases: []string{"members"}})
	addPrint(sdwanMemNode)
	addRemove(sdwanMemNode)
	addEnableDisable(sdwanMemNode)

	sdwanMemAdd := sdwanMemNode.AddChild(&Node{Name: "add"})
	sdwanMemAdd.AddChild(&Node{Name: "group=", Dynamic: dynSDWANGroups})
	sdwanMemAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	sdwanMemAdd.AddChild(&Node{Name: "gateway="})
	sdwanMemAdd.AddChild(&Node{Name: "weight="})
	sdwanMemAdd.AddChild(&Node{Name: "priority="})
	sdwanMemAdd.AddChild(&Node{Name: "target-probe="})
	sdwanMemAdd.AddChild(&Node{Name: "max-latency="})
	sdwanMemAdd.AddChild(&Node{Name: "max-loss="})
	sdwanMemAdd.AddChild(&Node{Name: "comment="})

	sdwanMemSet := sdwanMemNode.AddChild(&Node{Name: "set"})
	sdwanMemSet.AddChild(&Node{Name: "group=", Dynamic: dynSDWANGroups})
	sdwanMemSet.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	sdwanMemSet.AddChild(&Node{Name: "gateway="})
	sdwanMemSet.AddChild(&Node{Name: "weight="})
	sdwanMemSet.AddChild(&Node{Name: "priority="})
	sdwanMemSet.AddChild(&Node{Name: "target-probe="})
	sdwanMemSet.AddChild(&Node{Name: "max-latency="})
	sdwanMemSet.AddChild(&Node{Name: "max-loss="})
	sdwanMemSet.AddChild(&Node{Name: "comment="})

	// Also accessible directly at root /sdwan
	root.AddChild(sdwanNode)

	// /ip reverse-proxy
	proxyNode := ipNode.AddChild(&Node{Name: "reverse-proxy", Aliases: []string{"reverseproxy", "proxy"}})
	addPrint(proxyNode)
	proxyNode.AddChild(&Node{Name: "status"})
	addRemove(proxyNode)
	addEnableDisable(proxyNode)
	proxyAdd := proxyNode.AddChild(&Node{Name: "add"})
	proxyAdd.AddChild(&Node{Name: "name="})
	proxyAdd.AddChild(&Node{Name: "target="})
	proxyAdd.AddChild(&Node{Name: "domains="})
	proxyAdd.AddChild(&Node{Name: "path="})
	proxyAdd.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"http", "https", "both"} }})
	proxyAdd.AddChild(&Node{Name: "certificate=", Dynamic: dynCertificates})
	proxyAdd.AddChild(&Node{Name: "strip-path=", Dynamic: func() []string { return []string{"yes", "no"} }})
	proxyAdd.AddChild(&Node{Name: "http-to-https=", Dynamic: func() []string { return []string{"yes", "no"} }})
	proxyAdd.AddChild(&Node{Name: "allowed-countries="})
	proxyAdd.AddChild(&Node{Name: "denied-countries="})
	proxyAdd.AddChild(&Node{Name: "allowed-address-list="})
	proxyAdd.AddChild(&Node{Name: "denied-address-list="})
	proxyAdd.AddChild(&Node{Name: "allowed-ip="})
	proxyAdd.AddChild(&Node{Name: "denied-ip="})

	proxySet := proxyNode.AddChild(&Node{Name: "set"})
	proxySet.AddChild(&Node{Name: "name="})
	proxySet.AddChild(&Node{Name: "target="})
	proxySet.AddChild(&Node{Name: "domains="})
	proxySet.AddChild(&Node{Name: "path="})
	proxySet.AddChild(&Node{Name: "protocol=", Dynamic: func() []string { return []string{"http", "https", "both"} }})
	proxySet.AddChild(&Node{Name: "certificate=", Dynamic: dynCertificates})
	proxySet.AddChild(&Node{Name: "strip-path=", Dynamic: func() []string { return []string{"yes", "no"} }})
	proxySet.AddChild(&Node{Name: "http-to-https=", Dynamic: func() []string { return []string{"yes", "no"} }})
	proxySet.AddChild(&Node{Name: "allowed-countries="})
	proxySet.AddChild(&Node{Name: "denied-countries="})
	proxySet.AddChild(&Node{Name: "allowed-address-list="})
	proxySet.AddChild(&Node{Name: "denied-address-list="})
	proxySet.AddChild(&Node{Name: "allowed-ip="})
	proxySet.AddChild(&Node{Name: "denied-ip="})

	proxyCfg := proxyNode.AddChild(&Node{Name: "config"})
	proxyCfg.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	proxyCfg.AddChild(&Node{Name: "http-port="})
	proxyCfg.AddChild(&Node{Name: "https-port="})
	proxyCfg.AddChild(&Node{Name: "default-cert=", Dynamic: dynCertificates})
	root.AddChild(proxyNode)

	// /ip webfilter
	wfNode := ipNode.AddChild(&Node{Name: "webfilter", Aliases: []string{"wf"}})
	addPrint(wfNode)
	addEnableDisable(wfNode)
	wfNode.AddChild(&Node{Name: "update-feeds", Aliases: []string{"sync"}})
	wfSet := wfNode.AddChild(&Node{Name: "set"})
	wfSet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfSet.AddChild(&Node{Name: "blocked-action=", Dynamic: func() []string { return []string{"blockpage", "sinkhole", "nxdomain"} }})
	wfSet.AddChild(&Node{Name: "block-page-ip="})
	wfSet.AddChild(&Node{Name: "safe-search=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfSet.AddChild(&Node{Name: "block-doh=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfSet.AddChild(&Node{Name: "upstream-dns="})
	wfSet.AddChild(&Node{Name: "intercept-interfaces=", Dynamic: dynInterfaces})
	wfSet.AddChild(&Node{Name: "intercept-subnets="})
	wfSet.AddChild(&Node{Name: "bypass-ips="})

	// /ip webfilter policy
	wfPolicy := wfNode.AddChild(&Node{Name: "policy", Aliases: []string{"policies"}})
	addPrint(wfPolicy)
	addRemove(wfPolicy)
	addEnableDisable(wfPolicy)
	wfPolicyAdd := wfPolicy.AddChild(&Node{Name: "add"})
	wfPolicyAdd.AddChild(&Node{Name: "name="})
	wfPolicyAdd.AddChild(&Node{Name: "priority="})
	wfPolicyAdd.AddChild(&Node{Name: "targets="})
	wfPolicyAdd.AddChild(&Node{Name: "categories=", Dynamic: dynWebFilterCategories})
	wfPolicyAdd.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfPolicyAdd.AddChild(&Node{Name: "comment="})

	wfPolicySet := wfPolicy.AddChild(&Node{Name: "set", Dynamic: dynWebFilterPolicies})
	wfPolicySet.AddChild(&Node{Name: "name="})
	wfPolicySet.AddChild(&Node{Name: "priority="})
	wfPolicySet.AddChild(&Node{Name: "targets="})
	wfPolicySet.AddChild(&Node{Name: "categories=", Dynamic: dynWebFilterCategories})
	wfPolicySet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfPolicySet.AddChild(&Node{Name: "comment="})

	// /ip webfilter rule
	wfRule := wfNode.AddChild(&Node{Name: "rule", Aliases: []string{"rules"}})
	addPrint(wfRule)
	addRemove(wfRule)
	addEnableDisable(wfRule)
	wfRuleAdd := wfRule.AddChild(&Node{Name: "add"})
	wfRuleAdd.AddChild(&Node{Name: "domain="})
	wfRuleAdd.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"allow", "block"} }})
	wfRuleAdd.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfRuleAdd.AddChild(&Node{Name: "comment="})

	wfRuleSet := wfRule.AddChild(&Node{Name: "set"})
	wfRuleSet.AddChild(&Node{Name: "domain="})
	wfRuleSet.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"allow", "block"} }})
	wfRuleSet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	wfRuleSet.AddChild(&Node{Name: "comment="})

	// /ip webfilter category
	wfCat := wfNode.AddChild(&Node{Name: "category", Aliases: []string{"categories"}})
	addPrint(wfCat)

	// /ip webfilter log
	wfLog := wfNode.AddChild(&Node{Name: "log", Aliases: []string{"logs"}})
	wfLogPrint := wfLog.AddChild(&Node{Name: "print", Aliases: []string{"pr", "show", "list"}})
	wfLogPrint.AddChild(&Node{Name: "limit="})
	wfLogPrint.AddChild(&Node{Name: "where="})

	root.AddChild(wfNode)

	// /ip neighbor
	neighborNode := ipNode.AddChild(&Node{Name: "neighbor", Aliases: []string{"neighbors"}})
	addPrint(neighborNode)
	discSet := neighborNode.AddChild(&Node{Name: "discovery-settings", Aliases: []string{"discovery-setting"}})
	addPrint(discSet)
	discSetSet := discSet.AddChild(&Node{Name: "set"})
	discSetSet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	discSetSet.AddChild(&Node{Name: "lldp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	discSetSet.AddChild(&Node{Name: "cdp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	discSetSet.AddChild(&Node{Name: "mndp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	discSetSet.AddChild(&Node{Name: "receive-only=", Dynamic: func() []string { return []string{"yes", "no"} }})
	discSetSet.AddChild(&Node{Name: "discover-interface-list=", Dynamic: func() []string { return []string{"all"} }})

	// 3. /routing
	routingNode := root.AddChild(&Node{Name: "routing"})
	routingNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})

	// /routing bgp
	bgpNode := routingNode.AddChild(&Node{Name: "bgp"})
	bgpInst := bgpNode.AddChild(&Node{Name: "instance"})
	addPrint(bgpInst)
	bgpInstSet := bgpInst.AddChild(&Node{Name: "set"})
	bgpInstSet.AddChild(&Node{Name: "as="})
	bgpInstSet.AddChild(&Node{Name: "router-id="})
	bgpInstSet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	bgpPeer := bgpNode.AddChild(&Node{Name: "peer", Aliases: []string{"peers", "connection"}})
	addPrint(bgpPeer)
	addRemove(bgpPeer)
	addEnableDisable(bgpPeer)
	bgpPeerAdd := bgpPeer.AddChild(&Node{Name: "add"})
	bgpPeerAdd.AddChild(&Node{Name: "name="})
	bgpPeerAdd.AddChild(&Node{Name: "remote-address="})
	bgpPeerAdd.AddChild(&Node{Name: "remote-as="})
	bgpPeerAdd.AddChild(&Node{Name: "description="})

	bgpNet := bgpNode.AddChild(&Node{Name: "network"})
	addPrint(bgpNet)
	addRemove(bgpNet)
	bgpNetAdd := bgpNet.AddChild(&Node{Name: "add"})
	bgpNetAdd.AddChild(&Node{Name: "network="})

	bgpRoutes := bgpNode.AddChild(&Node{Name: "routes"})
	addPrint(bgpRoutes)

	// /routing ospf
	ospfNode := routingNode.AddChild(&Node{Name: "ospf"})
	ospfInst := ospfNode.AddChild(&Node{Name: "instance", Aliases: []string{"instances"}})
	addPrint(ospfInst)
	addRemove(ospfInst)
	ospfInstAdd := ospfInst.AddChild(&Node{Name: "add"})
	ospfInstAdd.AddChild(&Node{Name: "name="})
	ospfInstAdd.AddChild(&Node{Name: "router-id="})
	ospfInstAdd.AddChild(&Node{Name: "redistribute-connected=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstAdd.AddChild(&Node{Name: "redistribute-static=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstAdd.AddChild(&Node{Name: "redistribute-bgp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstAdd.AddChild(&Node{Name: "default-metric="})
	ospfInstSet := ospfInst.AddChild(&Node{Name: "set"})
	ospfInstSet.AddChild(&Node{Name: "router-id="})
	ospfInstSet.AddChild(&Node{Name: "redistribute-connected=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstSet.AddChild(&Node{Name: "redistribute-static=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstSet.AddChild(&Node{Name: "redistribute-bgp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfInstSet.AddChild(&Node{Name: "default-metric="})
	ospfInstSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	ospfArea := ospfNode.AddChild(&Node{Name: "area", Aliases: []string{"areas"}})
	addPrint(ospfArea)
	addRemove(ospfArea)
	ospfAreaAdd := ospfArea.AddChild(&Node{Name: "add"})
	ospfAreaAdd.AddChild(&Node{Name: "name="})
	ospfAreaAdd.AddChild(&Node{Name: "area-id="})
	ospfAreaAdd.AddChild(&Node{Name: "instance="})
	ospfAreaAdd.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"default", "stub", "nssa"} }})
	ospfAreaAdd.AddChild(&Node{Name: "default-cost="})
	ospfAreaAdd.AddChild(&Node{Name: "no-summaries=", Dynamic: func() []string { return []string{"yes", "no"} }})

	ospfAreaRange := ospfNode.AddChild(&Node{Name: "area-range", Aliases: []string{"range", "ranges"}})
	addPrint(ospfAreaRange)
	addRemove(ospfAreaRange)
	ospfRangeAdd := ospfAreaRange.AddChild(&Node{Name: "add"})
	ospfRangeAdd.AddChild(&Node{Name: "prefix="})
	ospfRangeAdd.AddChild(&Node{Name: "area="})
	ospfRangeAdd.AddChild(&Node{Name: "cost="})
	ospfRangeAdd.AddChild(&Node{Name: "advertise=", Dynamic: func() []string { return []string{"yes", "no"} }})

	ospfIface := ospfNode.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces", "template", "templates"}})
	addPrint(ospfIface)
	addRemove(ospfIface)
	ospfIfaceAdd := ospfIface.AddChild(&Node{Name: "add"})
	ospfIfaceAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	ospfIfaceAdd.AddChild(&Node{Name: "area="})
	ospfIfaceAdd.AddChild(&Node{Name: "networks="})
	ospfIfaceAdd.AddChild(&Node{Name: "cost="})
	ospfIfaceAdd.AddChild(&Node{Name: "priority="})
	ospfIfaceAdd.AddChild(&Node{Name: "network-type=", Dynamic: func() []string { return []string{"broadcast", "point-to-point", "nonbroadcast", "point-to-multipoint"} }})
	ospfIfaceAdd.AddChild(&Node{Name: "passive=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ospfIfaceAdd.AddChild(&Node{Name: "auth=", Dynamic: func() []string { return []string{"none", "simple", "md5"} }})

	ospfSNbr := ospfNode.AddChild(&Node{Name: "static-neighbor", Aliases: []string{"static-neighbors"}})
	addPrint(ospfSNbr)
	addRemove(ospfSNbr)
	ospfSNbrAdd := ospfSNbr.AddChild(&Node{Name: "add"})
	ospfSNbrAdd.AddChild(&Node{Name: "address="})
	ospfSNbrAdd.AddChild(&Node{Name: "area="})
	ospfSNbrAdd.AddChild(&Node{Name: "poll-interval="})
	ospfSNbrAdd.AddChild(&Node{Name: "cost="})

	ospfNeighbor := ospfNode.AddChild(&Node{Name: "neighbor", Aliases: []string{"neighbors"}})
	addPrint(ospfNeighbor)

	ospfLSA := ospfNode.AddChild(&Node{Name: "lsa", Aliases: []string{"lsadb"}})
	addPrint(ospfLSA)

	ospfRoute := ospfNode.AddChild(&Node{Name: "route", Aliases: []string{"routes"}})
	addPrint(ospfRoute)

	// /routing filter
	routingFilter := routingNode.AddChild(&Node{Name: "filter"})
	addPrint(routingFilter)
	addRemove(routingFilter)
	addEnableDisable(routingFilter)
	rfAddDirect := routingFilter.AddChild(&Node{Name: "add"})
	rfAddDirect.AddChild(&Node{Name: "chain="})
	rfAddDirect.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "discard", "reject"} }})
	rfAddDirect.AddChild(&Node{Name: "rule="})
	rfAddDirect.AddChild(&Node{Name: "prefix="})
	rfAddDirect.AddChild(&Node{Name: "prefix-len="})
	rfAddDirect.AddChild(&Node{Name: "rule-order="})
	rfAddDirect.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfAddDirect.AddChild(&Node{Name: "comment="})

	rfRule := routingFilter.AddChild(&Node{Name: "rule", Aliases: []string{"rules"}})
	addPrint(rfRule)
	addRemove(rfRule)
	addEnableDisable(rfRule)
	rfRule.AddChild(&Node{Name: "move"})
	rfRuleSet := rfRule.AddChild(&Node{Name: "set"})
	rfRuleSet.AddChild(&Node{Name: "chain="})
	rfRuleSet.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "discard", "reject"} }})
	rfRuleSet.AddChild(&Node{Name: "rule="})
	rfRuleSet.AddChild(&Node{Name: "prefix="})
	rfRuleSet.AddChild(&Node{Name: "prefix-len="})
	rfRuleSet.AddChild(&Node{Name: "rule-order="})
	rfRuleSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfRuleSet.AddChild(&Node{Name: "comment="})

	rfRuleAdd := rfRule.AddChild(&Node{Name: "add"})
	rfRuleAdd.AddChild(&Node{Name: "chain="})
	rfRuleAdd.AddChild(&Node{Name: "action=", Dynamic: func() []string { return []string{"accept", "discard", "reject"} }})
	rfRuleAdd.AddChild(&Node{Name: "rule="})
	rfRuleAdd.AddChild(&Node{Name: "prefix="})
	rfRuleAdd.AddChild(&Node{Name: "prefix-len="})
	rfRuleAdd.AddChild(&Node{Name: "rule-order="})
	rfRuleAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfRuleAdd.AddChild(&Node{Name: "comment="})

	rfComm := routingFilter.AddChild(&Node{Name: "community-list", Aliases: []string{"community-lists"}})
	addPrint(rfComm)
	addRemove(rfComm)
	addEnableDisable(rfComm)
	rfCommSet := rfComm.AddChild(&Node{Name: "set"})
	rfCommSet.AddChild(&Node{Name: "name="})
	rfCommSet.AddChild(&Node{Name: "communities="})
	rfCommSet.AddChild(&Node{Name: "regexp="})
	rfCommSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfCommSet.AddChild(&Node{Name: "comment="})

	rfCommAdd := rfComm.AddChild(&Node{Name: "add"})
	rfCommAdd.AddChild(&Node{Name: "name="})
	rfCommAdd.AddChild(&Node{Name: "communities="})
	rfCommAdd.AddChild(&Node{Name: "regexp="})
	rfCommAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfCommAdd.AddChild(&Node{Name: "comment="})

	rfAS := routingFilter.AddChild(&Node{Name: "as-list", Aliases: []string{"as-lists", "num-list", "num-lists"}})
	addPrint(rfAS)
	addRemove(rfAS)
	addEnableDisable(rfAS)
	rfASSet := rfAS.AddChild(&Node{Name: "set"})
	rfASSet.AddChild(&Node{Name: "name="})
	rfASSet.AddChild(&Node{Name: "range="})
	rfASSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfASSet.AddChild(&Node{Name: "comment="})

	rfASAdd := rfAS.AddChild(&Node{Name: "add"})
	rfASAdd.AddChild(&Node{Name: "name="})
	rfASAdd.AddChild(&Node{Name: "range="})
	rfASAdd.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})
	rfASAdd.AddChild(&Node{Name: "comment="})

	// /routing rip
	ripNode := routingNode.AddChild(&Node{Name: "rip"})
	ripInst := ripNode.AddChild(&Node{Name: "instance", Aliases: []string{"instances"}})
	addPrint(ripInst)
	addRemove(ripInst)
	addEnableDisable(ripInst)
	ripInstAdd := ripInst.AddChild(&Node{Name: "add"})
	ripInstAdd.AddChild(&Node{Name: "name="})
	ripInstAdd.AddChild(&Node{Name: "version=", Dynamic: func() []string { return []string{"1", "2"} }})
	ripInstAdd.AddChild(&Node{Name: "redistribute-connected=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ripInstAdd.AddChild(&Node{Name: "redistribute-static=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ripInstAdd.AddChild(&Node{Name: "redistribute-ospf=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ripInstAdd.AddChild(&Node{Name: "redistribute-bgp=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ripInstAdd.AddChild(&Node{Name: "redistribute-default=", Dynamic: func() []string { return []string{"yes", "no"} }})

	ripIface := ripNode.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces"}})
	addPrint(ripIface)
	addRemove(ripIface)
	addEnableDisable(ripIface)
	ripIfaceAdd := ripIface.AddChild(&Node{Name: "add"})
	ripIfaceAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	ripIfaceAdd.AddChild(&Node{Name: "instance="})
	ripIfaceAdd.AddChild(&Node{Name: "metric="})
	ripIfaceAdd.AddChild(&Node{Name: "mode=", Dynamic: func() []string { return []string{"multicast", "broadcast"} }})
	ripIfaceAdd.AddChild(&Node{Name: "passive=", Dynamic: func() []string { return []string{"yes", "no"} }})
	ripIfaceAdd.AddChild(&Node{Name: "use-bfd=", Dynamic: func() []string { return []string{"yes", "no"} }})

	ripNbr := ripNode.AddChild(&Node{Name: "neighbor", Aliases: []string{"neighbors"}})
	addPrint(ripNbr)
	addRemove(ripNbr)
	ripNbrAdd := ripNbr.AddChild(&Node{Name: "add"})
	ripNbrAdd.AddChild(&Node{Name: "address="})
	ripNbrAdd.AddChild(&Node{Name: "instance="})

	ripRoutes := ripNode.AddChild(&Node{Name: "routes", Aliases: []string{"route"}})
	addPrint(ripRoutes)

	// /routing bfd
	bfdNode := routingNode.AddChild(&Node{Name: "bfd"})
	bfdInst := bfdNode.AddChild(&Node{Name: "instance"})
	addPrint(bfdInst)
	bfdInstSet := bfdInst.AddChild(&Node{Name: "set"})
	bfdInstSet.AddChild(&Node{Name: "enabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	bfdIface := bfdNode.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces"}})
	addPrint(bfdIface)
	addRemove(bfdIface)
	addEnableDisable(bfdIface)
	bfdIfaceAdd := bfdIface.AddChild(&Node{Name: "add"})
	bfdIfaceAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	bfdIfaceAdd.AddChild(&Node{Name: "min-rx="})
	bfdIfaceAdd.AddChild(&Node{Name: "min-tx="})
	bfdIfaceAdd.AddChild(&Node{Name: "idle-tx="})
	bfdIfaceAdd.AddChild(&Node{Name: "multiplier="})
	bfdIfaceAdd.AddChild(&Node{Name: "passive=", Dynamic: func() []string { return []string{"yes", "no"} }})

	bfdPeer := bfdNode.AddChild(&Node{Name: "peer", Aliases: []string{"peers", "neighbor", "neighbors"}})
	addPrint(bfdPeer)
	addRemove(bfdPeer)
	bfdPeerAdd := bfdPeer.AddChild(&Node{Name: "add"})
	bfdPeerAdd.AddChild(&Node{Name: "address="})
	bfdPeerAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	bfdPeerAdd.AddChild(&Node{Name: "multihop=", Dynamic: func() []string { return []string{"yes", "no"} }})

	bfdSession := bfdNode.AddChild(&Node{Name: "session", Aliases: []string{"sessions"}})
	addPrint(bfdSession)

	// /routing babel
	babelNode := routingNode.AddChild(&Node{Name: "babel"})
	babelInst := babelNode.AddChild(&Node{Name: "instance", Aliases: []string{"instances"}})
	addPrint(babelInst)
	addRemove(babelInst)
	addEnableDisable(babelInst)
	babelInstAdd := babelInst.AddChild(&Node{Name: "add"})
	babelInstAdd.AddChild(&Node{Name: "name="})
	babelInstAdd.AddChild(&Node{Name: "router-id="})
	babelInstAdd.AddChild(&Node{Name: "redistribute-connected=", Dynamic: func() []string { return []string{"yes", "no"} }})
	babelInstAdd.AddChild(&Node{Name: "redistribute-static=", Dynamic: func() []string { return []string{"yes", "no"} }})
	babelInstAdd.AddChild(&Node{Name: "redistribute-ospf=", Dynamic: func() []string { return []string{"yes", "no"} }})
	babelInstAdd.AddChild(&Node{Name: "redistribute-bgp=", Dynamic: func() []string { return []string{"yes", "no"} }})

	babelIface := babelNode.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces", "interface-template", "interface-templates"}})
	addPrint(babelIface)
	addRemove(babelIface)
	addEnableDisable(babelIface)
	babelIfaceAdd := babelIface.AddChild(&Node{Name: "add"})
	babelIfaceAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	babelIfaceAdd.AddChild(&Node{Name: "instance="})
	babelIfaceAdd.AddChild(&Node{Name: "type=", Dynamic: func() []string { return []string{"wired", "wireless"} }})
	babelIfaceAdd.AddChild(&Node{Name: "rxcost="})
	babelIfaceAdd.AddChild(&Node{Name: "hello-interval="})
	babelIfaceAdd.AddChild(&Node{Name: "update-interval="})
	babelIfaceAdd.AddChild(&Node{Name: "auth=", Dynamic: func() []string { return []string{"none", "mac"} }})
	babelIfaceAdd.AddChild(&Node{Name: "auth-key="})

	babelIfaceLive := babelNode.AddChild(&Node{Name: "interface-live", Aliases: []string{"interfaces-live", "live"}})
	addPrint(babelIfaceLive)

	babelNbr := babelNode.AddChild(&Node{Name: "neighbor", Aliases: []string{"neighbors"}})
	addPrint(babelNbr)

	babelRoutes := babelNode.AddChild(&Node{Name: "routes", Aliases: []string{"route"}})
	addPrint(babelRoutes)

	// /routing radv
	radvNode := routingNode.AddChild(&Node{Name: "radv"})
	radvInst := radvNode.AddChild(&Node{Name: "instance", Aliases: []string{"instances"}})
	addPrint(radvInst)
	addRemove(radvInst)
	addEnableDisable(radvInst)
	radvInstAdd := radvInst.AddChild(&Node{Name: "add"})
	radvInstAdd.AddChild(&Node{Name: "name="})

	radvIface := radvNode.AddChild(&Node{Name: "interface", Aliases: []string{"interfaces"}})
	addPrint(radvIface)
	addRemove(radvIface)
	addEnableDisable(radvIface)
	radvIfaceAdd := radvIface.AddChild(&Node{Name: "add"})
	radvIfaceAdd.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	radvIfaceAdd.AddChild(&Node{Name: "instance="})
	radvIfaceAdd.AddChild(&Node{Name: "min-ra-interval="})
	radvIfaceAdd.AddChild(&Node{Name: "max-ra-interval="})
	radvIfaceAdd.AddChild(&Node{Name: "default-lifetime="})
	radvIfaceAdd.AddChild(&Node{Name: "prefixes="})
	radvIfaceAdd.AddChild(&Node{Name: "rdnss="})

	// 4. /tool
	toolNode := root.AddChild(&Node{Name: "tool"})
	toolPing := toolNode.AddChild(&Node{Name: "ping"})
	toolPing.AddChild(&Node{Name: "count="})
	toolPing.AddChild(&Node{Name: "size="})
	toolPing.AddChild(&Node{Name: "interval="})

	toolTrace := toolNode.AddChild(&Node{Name: "traceroute"})
	toolTrace.AddChild(&Node{Name: "max-hops="})

	toolBtest := toolNode.AddChild(&Node{Name: "bandwidth-test", Aliases: []string{"btest"}})
	toolBtest.AddChild(&Node{Name: "target="})
	toolBtest.AddChild(&Node{Name: "duration="})
	toolBtest.AddChild(&Node{Name: "direction=", Dynamic: func() []string { return []string{"receive", "send", "both"} }})

	toolNetwatch := toolNode.AddChild(&Node{Name: "netwatch"})
	addPrint(toolNetwatch)
	addRemove(toolNetwatch)
	toolNWAdd := toolNetwatch.AddChild(&Node{Name: "add"})
	toolNWAdd.AddChild(&Node{Name: "host="})
	toolNWAdd.AddChild(&Node{Name: "interval="})
	toolNWAdd.AddChild(&Node{Name: "timeout="})

	toolIPScan := toolNode.AddChild(&Node{Name: "ip-scan"})
	toolIPScan.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})
	toolIPScan.AddChild(&Node{Name: "address-range="})

	toolTorch := toolNode.AddChild(&Node{Name: "torch", Aliases: []string{"sniff"}})
	toolTorch.AddChild(&Node{Name: "interface=", Dynamic: dynInterfaces})

	// 5. /log
	logNode := root.AddChild(&Node{Name: "log"})
	logPrint := logNode.AddChild(&Node{Name: "print", Aliases: []string{"pr", "show"}})
	logPrint.AddChild(&Node{Name: "limit="})
	logPrint.AddChild(&Node{Name: "filter="})

	// 6. /user
	userNode := root.AddChild(&Node{Name: "user", Aliases: []string{"users"}})
	userNode.AddChild(&Node{Name: "export", Children: []*Node{{Name: "file="}}})
	addPrint(userNode)
	addRemove(userNode)
	userAdd := userNode.AddChild(&Node{Name: "add"})
	userAdd.AddChild(&Node{Name: "name="})
	userAdd.AddChild(&Node{Name: "password="})
	userAdd.AddChild(&Node{Name: "role=", Dynamic: func() []string { return []string{"admin", "full", "read", "viewer"} }})
	userAdd.AddChild(&Node{Name: "comment="})

	userSet := userNode.AddChild(&Node{Name: "set"})
	userSet.AddChild(&Node{Name: "name="})
	userSet.AddChild(&Node{Name: "password="})
	userSet.AddChild(&Node{Name: "role=", Dynamic: func() []string { return []string{"admin", "full", "read", "viewer"} }})
	userSet.AddChild(&Node{Name: "comment="})
	userSet.AddChild(&Node{Name: "disabled=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// 7. /system
	sysNode := root.AddChild(&Node{Name: "system"})
	sysSvc := sysNode.AddChild(&Node{Name: "service", Aliases: []string{"services", "daemon", "daemons"}})
	addPrint(sysSvc)
	dynSystemDaemons := func() []string {
		return []string{"bird", "frr", "dnsmasq", "keepalived", "strongswan", "xl2tpd", "pptpd", "mstpd", "ulogd2", "ssh", "cron", "debtik", "all"}
	}
	sysSvc.AddChild(&Node{Name: "start", Dynamic: dynSystemDaemons})
	sysSvc.AddChild(&Node{Name: "stop", Dynamic: dynSystemDaemons})
	sysSvc.AddChild(&Node{Name: "restart", Dynamic: dynSystemDaemons})
	sysSvc.AddChild(&Node{Name: "start-all"})
	sysSvc.AddChild(&Node{Name: "stop-all"})
	sysSvc.AddChild(&Node{Name: "restart-all"})

	sysRes := sysNode.AddChild(&Node{Name: "resource"})
	addPrint(sysRes)

	sysIdent := sysNode.AddChild(&Node{Name: "identity"})
	addPrint(sysIdent)
	sysIdentSet := sysIdent.AddChild(&Node{Name: "set"})
	sysIdentSet.AddChild(&Node{Name: "name="})

	sysBackup := sysNode.AddChild(&Node{Name: "backup"})
	addPrint(sysBackup)
	sysBackupSave := sysBackup.AddChild(&Node{Name: "save"})
	sysBackupSave.AddChild(&Node{Name: "name="})
	sysBackupSave.AddChild(&Node{Name: "comment="})
	sysBackupLoad := sysBackup.AddChild(&Node{Name: "load", Aliases: []string{"restore"}})
	sysBackupLoad.AddChild(&Node{Name: "name="})
	sysBackupRem := sysBackup.AddChild(&Node{Name: "remove", Aliases: []string{"rem", "delete"}})
	sysBackupRem.AddChild(&Node{Name: "name="})

	sysPkg := sysNode.AddChild(&Node{Name: "package", Aliases: []string{"upgrade"}})
	addPrint(sysPkg)
	sysPkgUpdate := sysPkg.AddChild(&Node{Name: "update"})
	sysPkgUpdate.AddChild(&Node{Name: "check"})
	sysPkgUpdate.AddChild(&Node{Name: "install"})

	sysNode.AddChild(&Node{Name: "reboot"})
	sysNode.AddChild(&Node{Name: "shutdown", Aliases: []string{"poweroff"}})

	// 8. /certificate
	certNode := root.AddChild(&Node{Name: "certificate", Aliases: []string{"certificates", "cert"}})
	addPrint(certNode)
	certNode.AddChild(&Node{Name: "remove", Aliases: []string{"rem", "delete"}, Dynamic: dynCertificates})
	certNode.AddChild(&Node{Name: "export", Dynamic: dynCertificates})

	certAddCA := certNode.AddChild(&Node{Name: "add-ca"})
	certAddCA.AddChild(&Node{Name: "name="})
	certAddCA.AddChild(&Node{Name: "common-name="})
	certAddCA.AddChild(&Node{Name: "days="})
	certAddCA.AddChild(&Node{Name: "key-type=", Dynamic: func() []string { return []string{"RSA-2048", "RSA-4096", "ECDSA-P256"} }})

	certAdd := certNode.AddChild(&Node{Name: "add"})
	certAdd.AddChild(&Node{Name: "name="})
	certAdd.AddChild(&Node{Name: "common-name="})
	certAdd.AddChild(&Node{Name: "ca=", Dynamic: dynCAs})
	certAdd.AddChild(&Node{Name: "sans="})
	certAdd.AddChild(&Node{Name: "days="})
	certAdd.AddChild(&Node{Name: "key-type=", Dynamic: func() []string { return []string{"RSA-2048", "RSA-4096", "ECDSA-P256"} }})

	certLE := certNode.AddChild(&Node{Name: "issue-letsencrypt"})
	certLE.AddChild(&Node{Name: "domain="})
	certLE.AddChild(&Node{Name: "email="})
	certLE.AddChild(&Node{Name: "name="})
	certLE.AddChild(&Node{Name: "staging=", Dynamic: func() []string { return []string{"yes", "no"} }})

	// 9. Direct root utility commands
	root.AddChild(&Node{Name: "clear"})
	root.AddChild(&Node{Name: "help", Aliases: []string{"?"}})
	root.AddChild(&Node{Name: "quit"})
	root.AddChild(&Node{Name: "exit"})
	root.AddChild(&Node{Name: "ping"})
	root.AddChild(&Node{Name: "traceroute"})

	// 10. Export & Import
	exportNode := root.AddChild(&Node{Name: "export", Description: "Export active configuration commands"})
	exportNode.AddChild(&Node{Name: "file="})
	exportNode.AddChild(&Node{Name: "show-sensitive"})
	exportNode.AddChild(&Node{Name: "verbose"})

	importNode := root.AddChild(&Node{Name: "import", Description: "Import configuration script"})
	importNode.AddChild(&Node{Name: "file="})

	return root
}
