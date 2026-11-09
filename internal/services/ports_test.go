package services

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagementPortDefaultsAndLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "services.json")
	m := NewManager(path)
	if got, _ := m.GetService("www"); got.Port != 8080 {
		t.Fatalf("www default port=%d", got.Port)
	}
	if got, _ := m.GetService("www-ssl"); got.Port != 4443 {
		t.Fatalf("www-ssl default port=%d", got.Port)
	}
	legacy := `[{"name":"www","port":80},{"name":"www-ssl","port":443,"disabled":true}]`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m = NewManager(path)
	if got, _ := m.GetService("www"); got.Port != 8080 {
		t.Fatalf("migrated www port=%d", got.Port)
	}
	if got, _ := m.GetService("www-ssl"); got.Port != 4443 || !got.Disabled {
		t.Fatalf("migrated https service=%+v", got)
	}
}
