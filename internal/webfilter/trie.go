package webfilter

import (
	"strings"
	"sync"
)

type trieNode struct {
	children        map[string]*trieNode
	category        string
	otherCategories []string
	isEnd           bool
}

func newTrieNode() *trieNode {
	return &trieNode{
		children: make(map[string]*trieNode),
	}
}

// DomainTrie provides ultra-fast reverse-label matching for domain names and subdomains
type DomainTrie struct {
	mu    sync.RWMutex
	root  *trieNode
	count int
}

func NewDomainTrie() *DomainTrie {
	return &DomainTrie{
		root: newTrieNode(),
	}
}

// normalizeDomain strips protocols, trailing dots, wildcards, ports, adblock syntax, and converts to lowercase
func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "||")
	d = strings.TrimSuffix(d, "^")
	if idx := strings.Index(d, "/"); idx != -1 {
		d = d[:idx]
	}
	if idx := strings.Index(d, ":"); idx != -1 {
		d = d[:idx]
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	return d
}

// Insert adds a domain to the trie with an associated category
func (t *DomainTrie) Insert(domain string, category string) {
	d := normalizeDomain(domain)
	if d == "" {
		return
	}

	parts := strings.Split(d, ".")
	if len(parts) == 0 {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cur := t.root
	// Traverse from TLD to subdomains (reverse order)
	for i := len(parts) - 1; i >= 0; i-- {
		part := parts[i]
		child, exists := cur.children[part]
		if !exists {
			child = newTrieNode()
			cur.children[part] = child
		}
		cur = child
	}

	if !cur.isEnd {
		cur.isEnd = true
		cur.category = category
		t.count++
	} else if cur.category != category {
		found := false
		for _, c := range cur.otherCategories {
			if c == category {
				found = true
				break
			}
		}
		if !found {
			cur.otherCategories = append(cur.otherCategories, category)
		}
	}
}

// Match checks if domain or any of its parent domains match in the trie
func (t *DomainTrie) Match(domain string) (bool, string) {
	d := normalizeDomain(domain)
	if d == "" {
		return false, ""
	}

	parts := strings.Split(d, ".")
	if len(parts) == 0 {
		return false, ""
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	cur := t.root
	for i := len(parts) - 1; i >= 0; i-- {
		part := parts[i]
		child, exists := cur.children[part]
		if !exists {
			return false, ""
		}
		cur = child
		// If an ancestor domain matches (e.g. tiktok.com matched while checking sub.tiktok.com), return match!
		if cur.isEnd {
			return true, cur.category
		}
	}

	return cur.isEnd, cur.category
}

// MatchCategories returns every category on matching domains and their ancestors.
func (t *DomainTrie) MatchCategories(domain string) []string {
	parts := strings.Split(normalizeDomain(domain), ".")
	t.mu.RLock()
	defer t.mu.RUnlock()
	cur := t.root
	var categories []string
	for i := len(parts) - 1; i >= 0; i-- {
		cur = cur.children[parts[i]]
		if cur == nil {
			break
		}
		if cur.isEnd {
			categories = append(categories, cur.category)
			categories = append(categories, cur.otherCategories...)
		}
	}
	return categories
}

// Clear resets the trie
func (t *DomainTrie) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.root = newTrieNode()
	t.count = 0
}

// Count returns the number of unique domain rules
func (t *DomainTrie) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.count
}
