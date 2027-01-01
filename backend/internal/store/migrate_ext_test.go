package store_test

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"skeinworks/shim/internal/auth"
	"skeinworks/shim/internal/store"
)

// Passwords set by the v1 code still verify after the migration.
func TestMigrate_V1PasswordsStillVerify(t *testing.T) {
	p := filepath.Join(t.TempDir(), "household.db")
	in, err := os.Open("testdata/v1-household.db")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600)
	_, _ = io.Copy(out, in)
	in.Close()
	out.Close()
	s, err := store.OpenSQLite(p, func() time.Time { return time.Unix(1_800_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.View(func(db *store.DB) error {
		for _, u := range []string{"u-owner", "u-madam", "u-miss"} {
			if ok, _ := auth.Verify("fixture-password-1", db.Credential(u).Hash); !ok {
				t.Errorf("%s: migrated password does not verify", u)
			}
		}
		return nil
	})
}
