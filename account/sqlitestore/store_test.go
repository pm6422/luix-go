package sqlitestore

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pm6422/luix-go/account"
	_ "modernc.org/sqlite"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// A single connection exposes any query left open while another one starts.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	return db
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	store := New(openDB(t))

	if u := must(store.FindBySubject(ctx, "missing"))(t); u != nil {
		t.Fatalf("expected nil for a missing user, got %+v", u)
	}

	zone, picture := "Asia/Shanghai", "https://example.com/p.png"
	login := time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.FixedZone("CST", 8*3600))
	saved := must(store.Save(ctx, &account.AppUser{
		OIDCSub: "sub-1", Email: "Someone@Example.com", DisplayName: "测试", PictureURL: &picture,
		Enabled: true, TimeZoneID: &zone, TimeFormatID: "12h", LastLoginAt: &login,
		Roles: []string{"ROLE_VIEWER", "ROLE_ADMIN", "ROLE_ADMIN", " "},
	}))(t)
	if saved.ID == "" {
		t.Fatal("expected a generated ID")
	}

	for name, u := range map[string]*account.AppUser{
		"id":      must(store.FindByID(ctx, saved.ID))(t),
		"subject": must(store.FindBySubject(ctx, "sub-1"))(t),
		"email":   must(store.FindByEmailIgnoreCase(ctx, "someone@example.COM"))(t),
	} {
		if u == nil {
			t.Fatalf("%s lookup found nothing", name)
		}
		if u.DisplayName != "测试" || *u.PictureURL != picture || *u.TimeZoneID != zone || u.TimeFormatID != "12H" || !u.Enabled {
			t.Fatalf("%s lookup returned %+v", name, u)
		}
		if !u.LastLoginAt.Equal(login) || !u.CreatedAt.Equal(saved.CreatedAt) || !u.UpdatedAt.Equal(saved.UpdatedAt) {
			t.Fatalf("%s lookup lost timestamp precision: %+v", name, u)
		}
		if !slices.Equal(u.Roles, []string{"ROLE_ADMIN", "ROLE_VIEWER"}) {
			t.Fatalf("%s lookup returned roles %v", name, u.Roles)
		}
	}
}

func TestStoreUpdateKeepsCreatedAtAndClearsBlankFields(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	store := New(db)
	saved := must(store.Save(ctx, &account.AppUser{OIDCSub: "s", Email: "a@b.c", Enabled: true, Roles: []string{"ROLE_ADMIN"}}))(t)
	created := saved.CreatedAt

	updated := must(store.Save(ctx, &account.AppUser{ID: saved.ID, OIDCSub: "s2"}))(t)
	if !updated.CreatedAt.Equal(created) {
		t.Fatalf("created_at changed from %v to %v", created, updated.CreatedAt)
	}
	u := must(store.FindBySubject(ctx, "s2"))(t)
	if u == nil || u.Enabled || u.Email != "" || u.LastLoginAt != nil || u.Roles == nil || len(u.Roles) != 0 {
		t.Fatalf("unexpected user after update: %+v", u)
	}
	var nullEmails int
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_user WHERE email IS NULL`).Scan(&nullEmails); err != nil || nullEmails != 1 {
		t.Fatalf("blank email should be stored as NULL, got %d (%v)", nullEmails, err)
	}
}

func TestStoreRejectsDuplicateSubject(t *testing.T) {
	ctx := context.Background()
	store := New(openDB(t))
	must(store.Save(ctx, &account.AppUser{OIDCSub: "same"}))(t)
	if _, err := store.Save(ctx, &account.AppUser{OIDCSub: "same"}); err == nil {
		t.Fatal("expected a unique constraint error")
	}
	if n := must(store.Count(ctx))(t); n != 1 {
		t.Fatalf("expected 1 user, got %d", n)
	}
}

func TestStoreListCountAndDelete(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	store := New(db)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// The whole-second value sorts wrongly if fractional digits are not fixed width.
	for _, u := range []*account.AppUser{
		{ID: "3", OIDCSub: "c", CreatedAt: base.Add(time.Second), Enabled: false, Roles: []string{"ROLE_ADMIN"}},
		{ID: "2", OIDCSub: "b", CreatedAt: base.Add(500 * time.Millisecond), Enabled: true, Roles: []string{"ROLE_VIEWER"}},
		{ID: "1", OIDCSub: "a", CreatedAt: base, Enabled: true, Roles: []string{"ROLE_ADMIN"}},
	} {
		must(store.Save(ctx, u))(t)
	}
	var order string
	for _, u := range must(store.FindAllOrderByCreatedAtAsc(ctx))(t) {
		order += u.ID
	}
	if order != "123" {
		t.Fatalf("unexpected order %q", order)
	}
	if n := must(store.CountEnabledByRole(ctx, "ROLE_ADMIN"))(t); n != 1 {
		t.Fatalf("expected 1 enabled admin, got %d", n)
	}

	if err := store.DeleteByID(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	var orphans int
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_user_role WHERE user_id = '1'`).Scan(&orphans); err != nil || orphans != 0 {
		t.Fatalf("roles left behind: %d (%v)", orphans, err)
	}
	if n := must(store.Count(ctx))(t); n != 2 {
		t.Fatalf("expected 2 users, got %d", n)
	}
}

func TestStoreReadsTimestampColumns(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "ts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		CREATE TABLE app_user (id TEXT PRIMARY KEY, oidc_sub TEXT UNIQUE, email TEXT, display_name TEXT,
			picture_url TEXT, enabled BOOLEAN, time_zone_id TEXT, time_format_id TEXT,
			last_login_at TIMESTAMP, created_at TIMESTAMP, updated_at TIMESTAMP);
		CREATE TABLE app_user_role (user_id TEXT, role TEXT, PRIMARY KEY (user_id, role));`); err != nil {
		t.Fatal(err)
	}
	store := New(db)
	saved := must(store.Save(ctx, &account.AppUser{OIDCSub: "s", Enabled: true}))(t)
	u := must(store.FindBySubject(ctx, "s"))(t)
	if u == nil || !u.Enabled || !u.CreatedAt.Equal(saved.CreatedAt) {
		t.Fatalf("unexpected user %+v", u)
	}
}
