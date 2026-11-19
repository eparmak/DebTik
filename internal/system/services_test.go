package system

import (
	"testing"
	"time"
)

func TestParseSystemctlShowOutput(t *testing.T) {
	raw := []byte(`Id=bird.service
LoadState=loaded
ActiveState=active
SubState=running
MainPID=196
ActiveEnterTimestamp=Tue 2026-11-03 09:05:24 UTC
Description=BIRD Internet Routing Daemon

Id=frr.service
LoadState=loaded
ActiveState=active
SubState=running
MainPID=68226
ActiveEnterTimestamp=Tue 2026-11-03 15:31:55 UTC
Description=FRRouting

Id=nonexistent.service
LoadState=not-found
ActiveState=inactive
SubState=dead
MainPID=0
ActiveEnterTimestamp=
Description=nonexistent.service
`)

	props := parseSystemctlShowOutput(raw)
	if len(props) != 3 {
		t.Fatalf("expected 3 units, got %d", len(props))
	}

	bird := props["bird.service"]
	if bird == nil {
		t.Fatal("expected bird.service in props")
	}
	if bird["ActiveState"] != "active" || bird["MainPID"] != "196" {
		t.Fatalf("unexpected bird props: %+v", bird)
	}

	non := props["nonexistent.service"]
	if non == nil || non["LoadState"] != "not-found" {
		t.Fatalf("unexpected nonexistent props: %+v", non)
	}
}

func TestFormatSystemdTimestamp(t *testing.T) {
	refTime, _ := time.Parse("2006-01-02 15:04:05 MST", "2026-11-19 12:00:00 UTC")

	// 2 hours ago
	ts := "Thu 2026-11-19 10:00:00 UTC"
	got := formatSystemdTimestamp(ts, refTime)
	if got != "2h 0m" {
		t.Errorf("expected '2h 0m', got %q", got)
	}

	// 2 days ago
	ts2 := "Tue 2026-11-17 10:00:00 UTC"
	got2 := formatSystemdTimestamp(ts2, refTime)
	if got2 != "2d 2h 0m" {
		t.Errorf("expected '2d 2h 0m', got %q", got2)
	}

	// Empty
	if formatSystemdTimestamp("", refTime) != "-" {
		t.Errorf("expected '-', got %q", formatSystemdTimestamp("", refTime))
	}
}

func TestControlDaemonServiceProtection(t *testing.T) {
	err := ControlDaemonService("debtik", "stop")
	if err == nil {
		t.Fatal("expected error when stopping debtik, got nil")
	}
	if err.Error() == "" {
		t.Fatal("empty error message")
	}
}
