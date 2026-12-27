package postgres

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pm6422/luix-go/env"
)

func TestURL(t *testing.T) {
	read := func(values map[string]string) (string, error) {
		e := env.New(func(key string) (string, bool) { value, ok := values[key]; return value, ok })
		return URL(e, "app"), e.Err()
	}
	if got, err := read(map[string]string{"DATABASE_URL": "postgres://u:p@db/x?sslmode=require", "POSTGRES_HOST": "other"}); err != nil || got != "postgres://u:p@db/x?sslmode=require" {
		t.Errorf("DATABASE_URL: %q, %v", got, err)
	}
	const password = "p@ss:w#rd/?%123"
	got, err := read(map[string]string{"APP_ENV": "prod", "POSTGRES_PASSWORD": password, "POSTGRES_SSLMODE": "disable"})
	u, parseErr := url.Parse(got)
	if err != nil || parseErr != nil {
		t.Fatal(err, parseErr)
	}
	if p, _ := u.User.Password(); p != password || u.User.Username() != "postgres" || u.Host != "postgres:5432" || u.Path != "/app" || u.RawQuery != "sslmode=disable" {
		t.Errorf("got %q", got)
	}
	if got, _ := read(map[string]string{"POSTGRES_PASSWORD": "p"}); !inDocker() && !strings.Contains(got, "@localhost:5432/app") {
		t.Errorf("development: %q", got)
	}
	if _, err := read(nil); err == nil || !strings.Contains(err.Error(), "POSTGRES_PASSWORD") {
		t.Errorf("without a password: %v", err)
	}
}

// TestDatabase needs an empty database, such as
// TEST_DATABASE_URL=postgres://postgres:test@localhost:5432/postgres.
func TestDatabase(t *testing.T) {
	address := os.Getenv("TEST_DATABASE_URL")
	if address == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	scripts := fstest.MapFS{"db/migrations/00001_first.sql": {Data: []byte("-- +goose Up\nCREATE TABLE item (id INTEGER PRIMARY KEY);\n")}}
	pool, err := Open(ctx, address, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for range 2 { // the second start finds everything in place
		if err := Migrate(ctx, pool, scripts); err != nil {
			t.Fatal(err)
		}
	}
	var version int
	if err := pool.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&version); err != nil || version != 1 {
		t.Errorf("version %d, %v", version, err)
	}
}

func TestOpenStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := Open(ctx, "postgres://u:p@127.0.0.1:1/x", 1); err == nil || time.Since(started) > 2*time.Second {
		t.Errorf("got %v after %v", err, time.Since(started))
	}
}
