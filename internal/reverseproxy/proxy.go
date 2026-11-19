package reverseproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"debtik/internal/logging"
)

// MatchDomain checks if a given host matches a domain pattern.
// Handles port stripping, wildcards (*.example.com), exact matching, and global wildcards (*).
func MatchDomain(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(host))

	// Strip port from host if present
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	if pattern == "*" || pattern == "" {
		return true
	}

	if pattern == host {
		return true
	}

	// Wildcard domain: *.example.com matches sub.example.com
	if strings.HasPrefix(pattern, "*.") {
		root := pattern[2:]
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}

	return false
}

// MatchPath checks if request path matches the rule's path prefix.
// Normalized to avoid partial segment collisions (e.g. /app1 must not match /app100).
func MatchPath(rulePath, reqPath string) bool {
	cleanRule := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(rulePath), "/"))
	cleanReq := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(reqPath), "/"))

	if cleanRule == "/" {
		return true
	}

	if cleanReq == cleanRule {
		return true
	}

	return strings.HasPrefix(cleanReq, cleanRule+"/")
}

// BuildTargetURL calculates the destination URL based on targetBase, rulePath, reqPath, and stripPath.
// Fully supports deep subfolder paths (e.g. /app1/module1/attribute1), trailing slashes, and query params.
func BuildTargetURL(targetBase *url.URL, rulePath, reqPath, rawQuery string, stripPath bool) *url.URL {
	u := *targetBase // shallow copy

	cleanReq := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(reqPath), "/"))
	cleanRule := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(rulePath), "/"))

	targetBasePath := targetBase.Path
	if targetBasePath == "" {
		targetBasePath = "/"
	}

	var finalPath string
	if stripPath {
		// Strip rulePath from the beginning of reqPath
		sub := strings.TrimPrefix(cleanReq, cleanRule)
		if !strings.HasPrefix(sub, "/") {
			sub = "/" + sub
		}
		finalPath = singleJoiningSlash(targetBasePath, sub)
	} else {
		// When not stripping, if target has a specific base path (not just "/"), append relative subpath
		if targetBasePath == "/" {
			finalPath = cleanReq
		} else {
			sub := strings.TrimPrefix(cleanReq, cleanRule)
			if !strings.HasPrefix(sub, "/") {
				sub = "/" + sub
			}
			finalPath = singleJoiningSlash(targetBasePath, sub)
		}
	}

	// Preserve trailing slash if present in incoming request
	if strings.HasSuffix(reqPath, "/") && !strings.HasSuffix(finalPath, "/") {
		finalPath += "/"
	}

	u.Path = finalPath

	// Merge query parameters
	if targetBase.RawQuery == "" {
		u.RawQuery = rawQuery
	} else if rawQuery == "" {
		u.RawQuery = targetBase.RawQuery
	} else {
		u.RawQuery = targetBase.RawQuery + "&" + rawQuery
	}

	return &u
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

type countingResponseWriter struct {
	http.ResponseWriter
	statusCode int
	bytesSent  uint64
}

func (w *countingResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *countingResponseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytesSent += uint64(n)
	return n, err
}

// Unwrap returns the underlying ResponseWriter, allowing http.ResponseController
// and reverse proxy protocol switches to access optional interfaces like http.Hijacker and http.Flusher.
func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Hijack implements http.Hijacker to allow WebSocket protocol upgrades.
func (w *countingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not implement http.Hijacker")
}

// Flush implements http.Flusher for streaming data and Server-Sent Events.
func (w *countingResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// ReadFrom delegates io.ReaderFrom to the underlying ResponseWriter if implemented.
func (w *countingResponseWriter) ReadFrom(src io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(src)
		w.bytesSent += uint64(n)
		return n, err
	}
	n, err := io.Copy(w.ResponseWriter, src)
	w.bytesSent += uint64(n)
	return n, err
}

// NewProxyHandler creates an http.Handler that reverses-proxies traffic according to the rule.
func NewProxyHandler(rule *Rule, onStats func(reqDelta, rxDelta, txDelta uint64)) (http.Handler, error) {
	backendURLs := make([]*url.URL, 0, len(rule.Backends))
	for _, backend := range rule.Backends {
		if backend.Enabled {
			u, e := url.Parse(backend.URL)
			if e != nil || u.Scheme == "" || u.Host == "" {
				return nil, fmt.Errorf("invalid backend URL %q", backend.URL)
			}
			backendURLs = append(backendURLs, u)
		}
	}
	if len(backendURLs) == 0 {
		target, err := url.Parse(rule.TargetURL)
		if err != nil || target.Scheme == "" || target.Host == "" {
			return nil, fmt.Errorf("invalid target URL %q", rule.TargetURL)
		}
		backendURLs = append(backendURLs, target)
	}
	if rule.BalanceMode != "" && rule.BalanceMode != "round_robin" && rule.BalanceMode != "failover" {
		return nil, fmt.Errorf("invalid backend strategy %q", rule.BalanceMode)
	}
	targetURL := backendURLs[0]
	var nextBackend atomic.Uint64
	keepAlive := rule.KeepAlive
	if len(rule.Backends) == 0 && !rule.KeepAlive {
		keepAlive = true
	} // Legacy rules retain persistent upstream connections.
	idleTimeout := 90 * time.Second
	if rule.KeepAliveSecs > 0 {
		idleTimeout = time.Duration(rule.KeepAliveSecs) * time.Second
	}
	if !keepAlive {
		idleTimeout = 1 * time.Millisecond
	}
	type backendContextKey struct{}
	selectedBackend := func() *url.URL {
		if len(backendURLs) == 1 {
			return backendURLs[0]
		}
		if rule.BalanceMode == "failover" {
			for _, candidate := range backendURLs {
				address := candidate.Host
				if _, _, err := net.SplitHostPort(address); err != nil {
					port := "80"
					if candidate.Scheme == "https" {
						port = "443"
					}
					address = net.JoinHostPort(candidate.Hostname(), port)
				}
				conn, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					return candidate
				}
			}
			return backendURLs[0]
		}
		return backendURLs[(nextBackend.Add(1)-1)%uint64(len(backendURLs))]
	}
	_ = targetURL

	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: !keepAlive,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	needsTLS := rule.InsecureTLS
	for _, backend := range backendURLs {
		if backend.Scheme == "https" {
			needsTLS = true
		}
	}
	if needsTLS {
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: rule.InsecureTLS,
		}
	}

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ModifyResponse: func(resp *http.Response) error {
			if req := resp.Request; req != nil && strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
				log.Printf("[ProxyWS] WebSocket handshake path=%s status=%d backend=%s", req.URL.Path, resp.StatusCode, req.URL.Host)
			}
			return nil
		},
		Director: func(req *http.Request) {
			backend, ok := req.Context().Value(backendContextKey{}).(*url.URL)
			if !ok {
				backend = targetURL
			}
			dest := BuildTargetURL(backend, rule.Path, req.URL.Path, req.URL.RawQuery, rule.StripPath)

			req.URL.Scheme = dest.Scheme
			req.URL.Host = dest.Host
			req.URL.Path = dest.Path
			req.URL.RawPath = ""
			req.URL.RawQuery = dest.RawQuery

			origHost := req.Host
			if !rule.PreserveHost {
				req.Host = backend.Host
			}

			// Forwarded headers
			if clientIP, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
				if prior := req.Header.Get("X-Forwarded-For"); prior != "" {
					req.Header.Set("X-Forwarded-For", prior+", "+clientIP)
				} else {
					req.Header.Set("X-Forwarded-For", clientIP)
				}
				req.Header.Set("X-Real-IP", clientIP)
			}

			proto := "http"
			if req.TLS != nil {
				proto = "https"
			}
			req.Header.Set("X-Forwarded-Proto", proto)
			req.Header.Set("X-Forwarded-Host", origHost)

			// Custom headers
			for k, v := range rule.CustomHeaders {
				req.Header.Set(k, v)
			}

			// WebSocket support
			if req.Header.Get("Upgrade") != "" {
				req.Header.Set("Upgrade", req.Header.Get("Upgrade"))
				req.Header.Set("Connection", "Upgrade")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logging.Log("proxy,error", "Proxy error forwarding %s %s to %s: %v", r.Method, r.URL.Path, rule.TargetURL, err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, "<!DOCTYPE html><html><head><title>502 Bad Gateway - DebTik</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;} .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:32px;max-width:500px;text-align:center;box-shadow:0 10px 25px -5px rgba(0,0,0,0.5);} h1{color:#ef4444;margin-top:0;} p{color:#94a3b8;line-height:1.6;} code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#cbd5e1;}</style></head><body><div class=\"card\"><h1>502 Bad Gateway</h1><p><strong>DebTik Reverse Proxy</strong> could not connect to the upstream backend:</p><p><code>%s</code></p><p><small style=\"color:#64748b;\">%s</small></p></div></body></html>", html.EscapeString(rule.TargetURL), html.EscapeString(err.Error()))
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Access Control Check (Geo Location & IP / Address List)
		if allowed, reason := CheckRuleAccess(rule, r); !allowed {
			clientIP := ExtractClientIP(r)
			logging.Log("proxy,warning", "Reverse proxy access denied for client %s to rule %q: %s", clientIP, rule.Name, reason)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, "<!DOCTYPE html><html><head><title>403 Forbidden - DebTik</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;} .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:32px;max-width:520px;text-align:center;box-shadow:0 10px 25px -5px rgba(0,0,0,0.5);} h1{color:#f59e0b;margin-top:0;font-size:24px;} p{color:#94a3b8;line-height:1.6;font-size:14px;} .reason{background:#0f172a;border:1px solid #334155;padding:8px 12px;border-radius:6px;color:#f87171;font-family:monospace;font-size:12px;margin-top:16px;text-align:left;word-break:break-all;}</style></head><body><div class=\"card\"><h1>403 Forbidden</h1><p><strong>Access Denied:</strong> Your request has been blocked by the DebTik Reverse Proxy security policy.</p><div class=\"reason\">%s</div><p style=\"margin-top:20px;\"><small style=\"color:#64748b;\">Rule: %s &middot; Target: %s</small></p></div></body></html>", html.EscapeString(reason), html.EscapeString(rule.Name), html.EscapeString(rule.TargetURL))
			return
		}

		backend := selectedBackend()
		r = r.WithContext(context.WithValue(r.Context(), backendContextKey{}, backend))
		cw := &countingResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		var rxBytes uint64
		if r.ContentLength > 0 {
			rxBytes = uint64(r.ContentLength)
		}

		proxy.ServeHTTP(cw, r)

		if onStats != nil {
			onStats(1, rxBytes, cw.bytesSent)
		}
	}), nil
}
