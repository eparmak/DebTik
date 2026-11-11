package webfilter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBlockPageRendering(t *testing.T) {
	info := BlockInfo{
		Domain:    "gambling-casino-test.com",
		Category:  "Gambling",
		Policy:    "Office Strict Policy",
		Reason:    "Gambling sites are restricted",
		ClientIP:  "192.168.130.55",
		Timestamp: time.Now(),
	}

	htmlBytes := RenderBlockPage(info)
	htmlStr := string(htmlBytes)

	if !strings.Contains(htmlStr, "Access Blocked by Web Filtering") {
		t.Fatalf("expected title 'Access Blocked by Web Filtering'")
	}
	if !strings.Contains(htmlStr, "gambling-casino-test.com") {
		t.Fatalf("expected domain in HTML")
	}
	if !strings.Contains(htmlStr, "Gambling") {
		t.Fatalf("expected category in HTML")
	}
	if !strings.Contains(htmlStr, "192.168.130.55") {
		t.Fatalf("expected client IP in HTML")
	}
}

func TestRecentBlockCache(t *testing.T) {
	cache := NewRecentBlockCache()
	cache.Add("192.168.130.40", "badsite.com", "Malware", "Default Protection", "malware domain")

	info, ok := cache.Get("192.168.130.40", "badsite.com")
	if !ok {
		t.Fatalf("expected to find cached block info")
	}
	if info.Category != "Malware" {
		t.Fatalf("expected category Malware, got %s", info.Category)
	}

	// Lookup by domain only
	info2, ok2 := cache.Get("10.0.0.1", "badsite.com")
	if !ok2 || info2.Domain != "badsite.com" {
		t.Fatalf("expected domain match fallback in cache")
	}
}

func TestServeBlockPage(t *testing.T) {
	m := NewManager()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/blocked", nil)

	m.ServeBlockPage(rec, req, BlockInfo{
		Domain:   "blocked.lan",
		Category: "Adult",
		ClientIP: "192.168.1.100",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Access Blocked by Web Filtering") {
		t.Fatalf("expected block page content in response body")
	}
}
