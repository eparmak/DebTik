package webfilter

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BlockInfo captures the metadata associated with a blocked domain request
type BlockInfo struct {
	Domain    string
	Category  string
	Policy    string
	Reason    string
	ClientIP  string
	Timestamp time.Time
}

// RecentBlockCache keeps track of domains recently blocked by DNS filter
// so that when the browser subsequently issues an HTTP/HTTPS request for that domain,
// DebTik can instantly retrieve the exact Category, Policy, and Reason.
type RecentBlockCache struct {
	mu     sync.RWMutex
	blocks map[string]BlockInfo // key: clientIP + ":" + domain
}

func NewRecentBlockCache() *RecentBlockCache {
	return &RecentBlockCache{
		blocks: make(map[string]BlockInfo),
	}
}

func (c *RecentBlockCache) Add(clientIP, domain, category, policy, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	normDomain := strings.ToLower(strings.TrimSpace(domain))
	normIP := strings.TrimSpace(clientIP)
	key := normIP + ":" + normDomain

	c.blocks[key] = BlockInfo{
		Domain:    normDomain,
		Category:  category,
		Policy:    policy,
		Reason:    reason,
		ClientIP:  normIP,
		Timestamp: time.Now(),
	}

	// Periodic cleanup if map exceeds 5000 items
	if len(c.blocks) > 5000 {
		cutoff := time.Now().Add(-10 * time.Minute)
		for k, v := range c.blocks {
			if v.Timestamp.Before(cutoff) {
				delete(c.blocks, k)
			}
		}
	}
}

func (c *RecentBlockCache) Get(clientIP, domain string) (BlockInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	normDomain := strings.ToLower(strings.TrimSpace(domain))
	normIP := strings.TrimSpace(clientIP)
	key := normIP + ":" + normDomain

	info, ok := c.blocks[key]
	if ok && time.Since(info.Timestamp) <= 15*time.Minute {
		return info, true
	}

	// Try matching by domain only across recent entries
	for _, v := range c.blocks {
		if strings.EqualFold(v.Domain, normDomain) && time.Since(v.Timestamp) <= 15*time.Minute {
			return v, true
		}
	}

	return BlockInfo{}, false
}

// GetRouterIPForClient finds the most appropriate local router IP for the client,
// ensuring the client can reach the DebTik Web Block Page.
func (m *Manager) GetRouterIPForClient(clientIP string) net.IP {
	m.mu.RLock()
	customIP := m.settings.BlockPageIP
	m.mu.RUnlock()

	if customIP != "" {
		if ip := net.ParseIP(strings.TrimSpace(customIP)); ip != nil && ip.To4() != nil {
			return ip.To4()
		}
	}

	cIP := net.ParseIP(strings.TrimSpace(clientIP))

	ifaces, err := net.Interfaces()
	if err == nil {
		var firstNonLoopback net.IP
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok || ipNet.IP.To4() == nil {
					continue
				}
				if firstNonLoopback == nil {
					firstNonLoopback = ipNet.IP.To4()
				}
				if cIP != nil && ipNet.Contains(cIP) {
					return ipNet.IP.To4()
				}
			}
		}
		if firstNonLoopback != nil {
			return firstNonLoopback
		}
	}

	return net.IPv4(192, 168, 130, 1)
}

// CheckBlockedHTTP inspects an HTTP request (host header, client IP, path) to determine
// whether this request represents an intercepted blocked website attempt.
func (m *Manager) CheckBlockedHTTP(host, clientIP, path string) (bool, BlockInfo) {
	if !m.IsEnabled() {
		return false, BlockInfo{}
	}

	// Explicit block page path request
	if path == "/blocked" || path == "/access-blocked" || path == "/_debtik/blocked" {
		return true, BlockInfo{
			Domain:    host,
			Category:  "Web Filtering Policy",
			Policy:    "Enforced Policy",
			Reason:    "Access restricted by administrator policy",
			ClientIP:  clientIP,
			Timestamp: time.Now(),
		}
	}

	h := host
	if strings.Contains(h, ":") {
		if sh, _, err := net.SplitHostPort(h); err == nil {
			h = sh
		}
	}
	h = strings.ToLower(strings.TrimSpace(h))

	// Skip DebTik internal management hostnames and interface IPs
	if isLocalManagementHost(h) {
		return false, BlockInfo{}
	}

	// 1. Check recent blocked cache
	if info, ok := m.recentBlocks.Get(clientIP, h); ok {
		return true, info
	}

	// 2. Custom Blacklist
	if m.IsBlacklisted(h) {
		return true, BlockInfo{
			Domain:    h,
			Category:  "Custom Blacklist",
			Policy:    "Administrator Rule",
			Reason:    "Domain explicitly blacklisted by network administrator",
			ClientIP:  clientIP,
			Timestamp: time.Now(),
		}
	}

	// 3. Category match & Policy check
	matched, cat := m.trie.Match(h)
	if matched {
		pol := m.FindPolicyForClient(clientIP)
		if pol != nil && pol.Enabled && m.IsPolicyBlockingCategory(pol, cat) {
			catName := cat
			for _, c := range BuiltinCategories {
				if c.ID == cat {
					catName = c.Name
					break
				}
			}
			return true, BlockInfo{
				Domain:    h,
				Category:  catName,
				Policy:    pol.Name,
				Reason:    fmt.Sprintf("Category '%s' is restricted by security policy", catName),
				ClientIP:  clientIP,
				Timestamp: time.Now(),
			}
		}
	}

	return false, BlockInfo{}
}

func isLocalManagementHost(host string) bool {
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "router.lan" {
		return true
	}
	// Check if host matches any router interface IP
	if ip := net.ParseIP(host); ip != nil {
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				addrs, _ := iface.Addrs()
				for _, a := range addrs {
					if ipNet, ok := a.(*net.IPNet); ok {
						if ipNet.IP.Equal(ip) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// ServeBlockPage writes the full HTML block page with HTTP 403 Forbidden status
func (m *Manager) ServeBlockPage(w http.ResponseWriter, r *http.Request, info BlockInfo) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(RenderBlockPage(info))
}

// RenderBlockPage generates the HTML content for the DebTik Access Blocked landing page
func RenderBlockPage(info BlockInfo) []byte {
	domain := html.EscapeString(info.Domain)
	if domain == "" {
		domain = "Unknown Website"
	}
	category := html.EscapeString(info.Category)
	if category == "" {
		category = "Restricted Content"
	}
	policy := html.EscapeString(info.Policy)
	if policy == "" {
		policy = "Default Protection"
	}
	clientIP := html.EscapeString(info.ClientIP)
	if clientIP == "" {
		clientIP = "Unknown Client"
	}
	ts := info.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC")
	if info.Timestamp.IsZero() {
		ts = time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	}

	htmlContent := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en" class="h-full bg-[#0b101e]">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Access Blocked | DebTik Web Filtering</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: #0b101e;
      color: #f1f5f9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      position: relative;
      overflow-x: hidden;
    }
    .header {
      background: rgba(2, 6, 23, 0.6);
      backdrop-filter: blur(12px);
      border-bottom: 1px solid rgba(51, 65, 85, 0.8);
      padding: 16px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: relative;
      z-index: 10;
    }
    .brand-wrap { display: flex; items: center; gap: 12px; }
    .brand-logo {
      width: 38px; height: 38px; border-radius: 10px;
      background: #0f172a; border: 1px solid #334155;
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 4px 12px rgba(225, 29, 72, 0.3);
    }
    .brand-title { font-size: 14px; font-weight: 900; color: #fff; letter-spacing: 0.5px; }
    .brand-sub { font-size: 10px; color: #94a3b8; font-weight: 500; }
    .badge-denied {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 4px 10px; border-radius: 9999px;
      font-size: 11px; font-weight: 600;
      background: rgba(244, 63, 94, 0.15); color: #fda4af;
      border: 1px solid rgba(244, 63, 94, 0.35);
    }
    .dot-red {
      width: 7px; height: 7px; border-radius: 9999px; background: #f43f5e;
      box-shadow: 0 0 8px #f43f5e;
    }
    .main-wrap {
      flex: 1; display: flex; align-items: center; justify-content: center;
      padding: 32px 16px; position: relative; z-index: 10;
    }
    .card {
      width: 100%%; max-width: 560px;
      background: rgba(15, 23, 42, 0.92);
      border: 1px solid rgba(51, 65, 85, 0.85);
      border-radius: 20px;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.6);
      backdrop-filter: blur(16px);
      padding: 36px 32px;
      text-align: center;
      position: relative;
    }
    .shield-icon {
      width: 72px; height: 72px; margin: 0 auto 20px;
      border-radius: 18px;
      background: linear-gradient(135deg, rgba(244, 63, 94, 0.2), rgba(245, 158, 11, 0.12));
      border: 1px solid rgba(244, 63, 94, 0.4);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 10px 25px rgba(225, 29, 72, 0.25);
    }
    h1 {
      font-size: 24px; font-weight: 800; color: #ffffff;
      letter-spacing: -0.5px; margin-bottom: 8px;
    }
    p.desc {
      font-size: 13px; color: #94a3b8; line-height: 1.5;
      margin-bottom: 28px; max-width: 440px; margin-left: auto; margin-right: auto;
    }
    .details-box {
      background: rgba(2, 6, 23, 0.75);
      border: 1px solid #1e293b;
      border-radius: 12px;
      padding: 16px 18px;
      margin-bottom: 28px;
      text-align: left;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
    }
    .row {
      display: flex; align-items: center; justify-content: space-between;
      padding: 9px 0; border-bottom: 1px solid rgba(30, 41, 59, 0.8);
    }
    .row:last-child { border-bottom: none; padding-bottom: 2px; }
    .label {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 11px; font-weight: 600; text-transform: uppercase;
      letter-spacing: 0.5px; color: #64748b;
    }
    .val-domain { color: #fb7185; font-weight: 700; word-break: break-all; }
    .val-cat {
      background: rgba(245, 158, 11, 0.18); color: #fcd34d;
      border: 1px solid rgba(245, 158, 11, 0.35);
      padding: 2px 8px; border-radius: 9999px; font-size: 11px; font-weight: 600;
    }
    .val-pol { color: #e2e8f0; }
    .val-ip { color: #38bdf8; font-weight: 600; }
    .val-ts { color: #94a3b8; font-size: 11px; }
    .btn-group {
      display: flex; gap: 12px; justify-content: center;
      margin-bottom: 24px; flex-wrap: wrap;
    }
    .btn {
      padding: 10px 22px; border-radius: 12px; font-size: 12px; font-weight: 700;
      cursor: pointer; transition: all 0.2s ease; border: none; text-decoration: none;
    }
    .btn-back {
      background: #1e293b; color: #f1f5f9; border: 1px solid #334155;
    }
    .btn-back:hover { background: #334155; }
    .btn-retry {
      background: linear-gradient(135deg, #e11d48, #f43f5e); color: #fff;
      box-shadow: 0 4px 15px rgba(225, 29, 72, 0.35);
    }
    .btn-retry:hover { opacity: 0.92; }
    .help-text {
      font-size: 11px; color: #64748b; line-height: 1.5;
      padding-top: 16px; border-top: 1px solid rgba(51, 65, 85, 0.5);
    }
    .footer {
      border-top: 1px solid rgba(51, 65, 85, 0.5);
      background: rgba(2, 6, 23, 0.5);
      padding: 12px 24px; text-align: center;
      font-size: 11px; color: #64748b;
      display: flex; align-items: center; justify-content: center; gap: 6px;
      position: relative; z-index: 10;
    }
  </style>
</head>
<body>

  <header class="header">
    <div class="brand-wrap">
      <div class="brand-logo">
        <svg width="22" height="22" fill="none" stroke="#f43f5e" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
        </svg>
      </div>
      <div>
        <div class="brand-title">Deb<span style="color:#f43f5e">T</span><span style="color:#38bdf8">ik</span> Gateway</div>
        <div class="brand-sub">Enterprise Security &amp; Web Filtering</div>
      </div>
    </div>
    <div class="badge-denied">
      <span class="dot-red"></span>
      Access Denied
    </div>
  </header>

  <main class="main-wrap">
    <div class="card">
      <div class="shield-icon">
        <svg width="36" height="36" fill="none" stroke="#fb7185" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      </div>

      <h1>Access Blocked by Web Filtering</h1>
      <p class="desc">
        Access to this website has been restricted in accordance with your network organization security and content policies.
      </p>

      <div class="details-box">
        <div class="row">
          <span class="label">Blocked Website</span>
          <span class="val-domain">%s</span>
        </div>
        <div class="row">
          <span class="label">Category</span>
          <span class="val-cat">%s</span>
        </div>
        <div class="row">
          <span class="label">Enforced Policy</span>
          <span class="val-pol">%s</span>
        </div>
        <div class="row">
          <span class="label">Client IP</span>
          <span class="val-ip">%s</span>
        </div>
        <div class="row">
          <span class="label">Timestamp</span>
          <span class="val-ts">%s</span>
        </div>
      </div>

      <div class="btn-group">
        <button type="button" class="btn btn-back" onclick="window.history.back()">← Go Back</button>
        <button type="button" class="btn btn-retry" onclick="window.location.reload()">Try Again</button>
      </div>

      <div class="help-text">
        If you believe this website was blocked in error or require an exception for work purposes, please contact your network administrator with the details shown above.
      </div>
    </div>
  </main>

  <footer class="footer">
    <svg width="14" height="14" fill="none" stroke="#10b981" viewBox="0 0 24 24">
      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
    </svg>
    <span>Protected by DebTik Gateway • Enterprise Network Appliance</span>
  </footer>

</body>
</html>`, domain, category, policy, clientIP, ts)

	return []byte(htmlContent)
}
