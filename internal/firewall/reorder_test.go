package firewall

import (
	"testing"
)

func TestReorderFilterRules(t *testing.T) {
	mgr := &FirewallManager{
		filterRules: []FilterRule{
			{ID: "f1", Chain: "forward", Order: 1, Action: "accept"},
			{ID: "f2", Chain: "input", Order: 2, Action: "drop"},
			{ID: "f3", Chain: "forward", Order: 3, Action: "drop"},
			{ID: "f4", Chain: "forward", Order: 4, Action: "accept"},
		},
	}

	// Reorder forward rules: f4, then f1, then f3
	// f2 (input) should stay at its relative slot (index 1)
	mgr.filterRules = reorderRulesSubset(
		mgr.filterRules,
		func(r FilterRule) string { return r.ID },
		func(r *FilterRule, order int) { r.Order = order },
		[]string{"f4", "f1", "f3"},
	)

	expectedIDs := []string{"f4", "f2", "f1", "f3"}
	if len(mgr.filterRules) != len(expectedIDs) {
		t.Fatalf("expected %d rules, got %d", len(expectedIDs), len(mgr.filterRules))
	}
	for i, exp := range expectedIDs {
		if mgr.filterRules[i].ID != exp {
			t.Errorf("at index %d: expected %s, got %s", i, exp, mgr.filterRules[i].ID)
		}
		if mgr.filterRules[i].Order != i+1 {
			t.Errorf("at index %d: expected order %d, got %d", i, i+1, mgr.filterRules[i].Order)
		}
	}
}

func TestReorderNATRules(t *testing.T) {
	mgr := &FirewallManager{
		natRules: []NATRule{
			{ID: "n1", Chain: "srcnat", Order: 1, Action: "masquerade"},
			{ID: "n2", Chain: "dstnat", Order: 2, Action: "redirect"},
			{ID: "n3", Chain: "dstnat", Order: 3, Action: "dst-nat"},
		},
	}

	mgr.natRules = reorderRulesSubset(
		mgr.natRules,
		func(r NATRule) string { return r.ID },
		func(r *NATRule, order int) { r.Order = order },
		[]string{"n3", "n2"},
	)

	expectedIDs := []string{"n1", "n3", "n2"}
	for i, exp := range expectedIDs {
		if mgr.natRules[i].ID != exp {
			t.Errorf("at index %d: expected %s, got %s", i, exp, mgr.natRules[i].ID)
		}
		if mgr.natRules[i].Order != i+1 {
			t.Errorf("at index %d: expected order %d, got %d", i, i+1, mgr.natRules[i].Order)
		}
	}
}
