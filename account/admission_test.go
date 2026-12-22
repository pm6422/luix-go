package account_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/account/sqlitestore"
	_ "modernc.org/sqlite"
)

func newStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(sqlitestore.Schema); err != nil {
		t.Fatal(err)
	}
	return sqlitestore.New(db)
}

func TestUpsertWithoutPolicyKeepsFirstUserAdminRule(t *testing.T) {
	ctx := context.Background()
	svc := account.NewService(newStore(t), account.Properties{})
	first, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Email: "a@x"})
	if err != nil || !first.Enabled || !slices.Equal(first.Roles, []string{account.DefaultAdminRole}) {
		t.Fatalf("first user: %+v, %v", first, err)
	}
	second, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "2", Email: "b@x"})
	if err != nil || second.Enabled || !slices.Equal(second.Roles, []string{account.DefaultViewerRole}) {
		t.Fatalf("second user: %+v, %v", second, err)
	}
	if !svc.IsAdmitted(second) {
		t.Fatal("everyone is admitted when no policy is set")
	}
}

func TestAdmitEmails(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	svc := account.NewService(store, account.Properties{
		Admit: account.AdmitEmails([]string{" Boss@Example.com ", ""}, account.DefaultAdminRole),
	})
	no, yes := false, true

	for name, claims := range map[string]account.OIDCClaims{
		"other email":      {Subject: "1", Email: "other@example.com"},
		"no email":         {Subject: "1"},
		"unverified email": {Subject: "1", Email: "boss@example.com", EmailVerified: &no},
	} {
		if _, err := svc.UpsertOIDCUser(ctx, claims); !errors.Is(err, account.ErrAccessDenied) {
			t.Fatalf("%s: expected ErrAccessDenied, got %v", name, err)
		}
	}
	if n, err := store.Count(ctx); err != nil || n != 0 {
		t.Fatalf("rejected identities must not be stored, got %d (%v)", n, err)
	}

	user, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Email: "BOSS@example.com", EmailVerified: &yes})
	if err != nil || !user.Enabled || !user.HasRole(account.DefaultAdminRole) || !svc.IsAdmitted(user) {
		t.Fatalf("listed email: %+v, %v", user, err)
	}

	// Roles are granted again at sign-in, but an account disabled by hand stays disabled.
	user.Roles, user.Enabled = []string{account.DefaultViewerRole}, false
	if _, err := store.Save(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Email: "boss@example.com"})
	if err != nil || user.Enabled || !slices.Equal(user.Roles, []string{account.DefaultAdminRole}) {
		t.Fatalf("second sign-in: %+v, %v", user, err)
	}

	if account.NewService(store, account.Properties{Admit: account.AdmitEmails(nil)}).IsAdmitted(user) {
		t.Fatal("an empty list must admit nobody")
	}
}
