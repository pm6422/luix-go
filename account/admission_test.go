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

func TestOnlyVerifiedEmailsMatchAccounts(t *testing.T) {
	ctx := context.Background()
	no, yes := false, true
	for name, tc := range map[string]struct {
		verified *bool
		match    bool
	}{"verified": {&yes, true}, "unverified": {&no, false}, "no claim": {nil, false}} {
		t.Run(name, func(t *testing.T) {
			store := newStore(t)
			svc := account.NewService(store, account.Properties{})
			admin, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "admin", Email: "boss@example.com", EmailVerified: &yes})
			if err != nil {
				t.Fatal(err)
			}

			got, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "other", Email: "Boss@example.com", EmailVerified: tc.verified})
			if err != nil {
				t.Fatal(err)
			}
			if (got.ID == admin.ID) != tc.match {
				t.Fatalf("matched = %v, want %v", got.ID == admin.ID, tc.match)
			}
			if tc.match {
				return
			}
			if got.Email != "" || got.Enabled || got.HasRole(account.DefaultAdminRole) {
				t.Fatalf("a separate account without email or access was expected, got %+v", got)
			}

			// A known subject still signs in, but keeps its verified email.
			got, err = svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "admin", Email: "new@example.com", EmailVerified: tc.verified})
			if err != nil || got.ID != admin.ID || got.Email != "boss@example.com" {
				t.Fatalf("known subject: %+v, %v", got, err)
			}
		})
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
		"other email":       {Subject: "1", Email: "other@example.com"},
		"no email":          {Subject: "1"},
		"unverified email":  {Subject: "1", Email: "boss@example.com", EmailVerified: &no},
		"no verified claim": {Subject: "1", Email: "boss@example.com"},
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
	user, err = svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Email: "boss@example.com", EmailVerified: &yes})
	if err != nil || user.Enabled || !slices.Equal(user.Roles, []string{account.DefaultAdminRole}) {
		t.Fatalf("second sign-in: %+v, %v", user, err)
	}

	if account.NewService(store, account.Properties{Admit: account.AdmitEmails(nil)}).IsAdmitted(user) {
		t.Fatal("an empty list must admit nobody")
	}
}

func TestAdmitRoles(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	svc := account.NewService(store, account.Properties{Admit: account.AdmitRoles(map[string]string{
		"app:admin": account.DefaultAdminRole, "app:viewer": account.DefaultViewerRole, "": account.DefaultAdminRole,
	})})

	for name, roles := range map[string][]string{
		"no roles": nil, "blank": {""}, "other application": {"other:admin"}, "application role name": {account.DefaultAdminRole}, "other case": {"APP:ADMIN"},
	} {
		if _, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Roles: roles}); !errors.Is(err, account.ErrAccessDenied) {
			t.Fatalf("%s: expected ErrAccessDenied, got %v", name, err)
		}
	}

	user, err := svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Roles: []string{"other:admin", "app:admin", "app:admin"}})
	if err != nil || !user.Enabled || !slices.Equal(user.Roles, []string{account.DefaultAdminRole, "app:admin"}) || !svc.IsAdmitted(user) {
		t.Fatalf("admin: %+v, %v", user, err)
	}
	user, err = svc.UpsertOIDCUser(ctx, account.OIDCClaims{Subject: "1", Roles: []string{"app:viewer"}})
	if err != nil || user.HasRole(account.DefaultAdminRole) || !user.HasRole(account.DefaultViewerRole) || !svc.IsAdmitted(user) {
		t.Fatalf("downgraded: %+v, %v", user, err)
	}

	// An administrator from another policy has to sign in again.
	if svc.IsAdmitted(&account.AppUser{OIDCSub: "local:admin", Roles: []string{account.DefaultAdminRole}}) {
		t.Fatal("a session without a provider role must end")
	}
	if account.NewService(store, account.Properties{Admit: account.AdmitRoles(nil)}).IsAdmitted(user) {
		t.Fatal("an empty mapping must admit nobody")
	}
}
