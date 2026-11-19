package cli

import (
	"strings"
	"testing"

	"debtik/internal/auth"
)

func TestSystemServiceCLI(t *testing.T) {
	e := &Executor{}
	user := &auth.PublicUser{Username: "admin", Role: auth.RoleFull}

	// 1. Test /system service print
	res := e.handleSystemService([]string{"print"}, user)
	if !strings.Contains(res, "bird") || !strings.Contains(res, "debtik") {
		t.Fatalf("expected /system service print to contain bird and debtik, got:\n%s", res)
	}

	// 2. Test unknown subcommand
	resErr := e.handleSystemService([]string{"unknown_action"}, user)
	if !strings.Contains(resErr, "Usage:") {
		t.Fatalf("expected usage error, got %s", resErr)
	}
}
