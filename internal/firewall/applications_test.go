package firewall

import (
	"strings"
	"testing"
)

func TestMultiApplicationResolutionAndNormalization(t *testing.T) {
	norm1 := NormalizeAppIdentifier("telegram, whatsapp, group:streaming")
	norm2 := NormalizeAppIdentifier("group:streaming,whatsapp, telegram")
	if norm1 != norm2 {
		t.Fatalf("expected identical normalized string, got %q vs %q", norm1, norm2)
	}

	set1 := GetAppIPSetName("telegram, whatsapp, group:streaming")
	set2 := GetAppIPSetName("!group:streaming, telegram, whatsapp")
	if set1 != set2 {
		t.Fatalf("expected identical ipset hash, got %q vs %q", set1, set2)
	}
	if !strings.HasPrefix(set1, "dt_ap_") {
		t.Fatalf("expected dt_ap_ prefix, got %q", set1)
	}

	mgr := GetApplicationManager()
	subnets := mgr.ResolveSubnetsForIdentifier("telegram, group:streaming, whatsapp")
	if len(subnets) == 0 {
		t.Fatalf("expected resolved subnets for multi-app/group combination, got 0")
	}

	// Verify validation
	if !mgr.ValidateApplicationIdentifier("telegram, whatsapp, group:streaming") {
		t.Fatalf("expected validation to pass for valid multi-app combination")
	}
	if mgr.ValidateApplicationIdentifier("telegram, nonexistent_app_xyz") {
		t.Fatalf("expected validation to fail when invalid app is included")
	}
}
