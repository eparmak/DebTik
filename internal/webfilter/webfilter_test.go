package webfilter

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDomainTrie(t *testing.T) {
	trie := NewDomainTrie()

	trie.Insert("tiktok.com", "social_media")
	trie.Insert("bet365.com", "gambling")
	trie.Insert("pornhub.com", "adult")

	// Exact match
	matched, cat := trie.Match("tiktok.com")
	if !matched || cat != "social_media" {
		t.Fatalf("expected tiktok.com to match social_media, got matched=%v, cat=%s", matched, cat)
	}

	// Subdomain match
	matched, cat = trie.Match("v16.tiktok.com")
	if !matched || cat != "social_media" {
		t.Fatalf("expected v16.tiktok.com to match social_media, got matched=%v, cat=%s", matched, cat)
	}

	matched, cat = trie.Match("deep.sub.bet365.com")
	if !matched || cat != "gambling" {
		t.Fatalf("expected deep.sub.bet365.com to match gambling, got matched=%v, cat=%s", matched, cat)
	}

	// Negative match
	matched, cat = trie.Match("google.com")
	if matched {
		t.Fatalf("expected google.com not to match, got cat=%s", cat)
	}
}

func TestPolicyMatching(t *testing.T) {
	p := &Policy{
		Name:              "Kids",
		BlockedCategories: []string{"adult", "gambling"},
		ScheduleEnabled:   false,
	}

	m := &Manager{}

	if !m.IsPolicyBlockingCategory(p, "adult") {
		t.Fatalf("expected adult to be blocked")
	}
	if !m.IsPolicyBlockingCategory(p, "gambling") {
		t.Fatalf("expected gambling to be blocked")
	}
	if m.IsPolicyBlockingCategory(p, "gaming") {
		t.Fatalf("expected gaming not to be blocked")
	}
}

func TestPolicySchedule(t *testing.T) {
	now := time.Now()
	today := int(now.Weekday())

	p := &Policy{
		Name:              "Work Hours",
		BlockedCategories: []string{"social_media"},
		ScheduleEnabled:   true,
		ScheduleDays:      []int{today},
		ScheduleStart:     "00:00",
		ScheduleEnd:       "23:59",
	}

	m := &Manager{}
	if !m.IsPolicyBlockingCategory(p, "social_media") {
		t.Fatalf("expected social_media to be blocked within active schedule")
	}

	// Inactive day
	p.ScheduleDays = []int{(today + 1) % 7}
	if m.IsPolicyBlockingCategory(p, "social_media") {
		t.Fatalf("expected social_media not to be blocked on inactive day")
	}
}

func TestPolicyCategorySavingAndAliasing(t *testing.T) {
	// Saving invokes Apply; keep host firewall commands isolated.
	t.Setenv("PATH", t.TempDir())
	origConfig := ConfigFile
	ConfigFile = filepath.Join(t.TempDir(), "config.json")
	defer func() { ConfigFile = origConfig }()

	m := &Manager{}

	// Policy submitted with "categories" (frontend alias)
	p := Policy{
		ID:         "test-pol-1",
		Name:       "Test Office Policy",
		Categories: []string{"adult", "gambling", "social_media"},
	}

	if err := m.SavePolicy(p); err != nil {
		t.Fatalf("failed to save policy: %v", err)
	}

	pols := m.ListPolicies()
	if len(pols) == 0 {
		t.Fatalf("expected at least 1 policy")
	}

	saved := pols[0]
	if len(saved.BlockedCategories) != 3 {
		t.Fatalf("expected 3 blocked_categories, got %v", saved.BlockedCategories)
	}
	if len(saved.Categories) != 3 {
		t.Fatalf("expected 3 categories (alias), got %v", saved.Categories)
	}
	if !m.IsPolicyBlockingCategory(&saved, "social_media") {
		t.Fatalf("expected policy to block social_media")
	}
}

func TestSettingsAliasing(t *testing.T) {
	// Prevent this unit test from invoking the host firewall.
	t.Setenv("PATH", t.TempDir())
	origConfig := ConfigFile
	ConfigFile = filepath.Join(t.TempDir(), "config.json")
	defer func() { ConfigFile = origConfig }()

	m := &Manager{}

	s := WebFilterSettings{
		Enabled:           false,
		SafeSearchEnabled: true,
		BlockDoHDot:       true,
	}

	if err := m.SaveSettings(s); err != nil {
		t.Fatalf("failed to save settings: %v", err)
	}

	saved := m.GetSettings()
	if !saved.SafeSearch || !saved.SafeSearchEnabled {
		t.Fatalf("expected SafeSearch to be true and synchronized")
	}
	if !saved.BlockDoH || !saved.BlockDoHDot {
		t.Fatalf("expected BlockDoH to be true and synchronized")
	}
}

func TestAdultCategoryMatchesYouPorn(t *testing.T) {
	trie := NewDomainTrie()
	trie.Insert("youporn.com", "adult")

	// Domain and subdomains
	if matched, cat := trie.Match("youporn.com"); !matched || cat != "adult" {
		t.Fatalf("expected youporn.com to match adult, got %v (%s)", matched, cat)
	}
	if matched, cat := trie.Match("www.youporn.com"); !matched || cat != "adult" {
		t.Fatalf("expected www.youporn.com to match adult, got %v (%s)", matched, cat)
	}
	if matched, cat := trie.Match("m.youporn.com"); !matched || cat != "adult" {
		t.Fatalf("expected m.youporn.com to match adult, got %v (%s)", matched, cat)
	}
}
