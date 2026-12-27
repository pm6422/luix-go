package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestOpenAndMigrate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "new dir", "50% #1?.db")
	scripts := fstest.MapFS{"db/migrations/00001_first.sql": {Data: []byte("-- +goose Up\nCREATE TABLE item (id INTEGER PRIMARY KEY);\n")}}

	for range 2 { // the second start finds everything in place
		conn, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := Migrate(ctx, conn, scripts); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec("INSERT INTO item DEFAULT VALUES"); err != nil {
			t.Fatal(err)
		}
		var mode string
		var foreignKeys int
		if err := conn.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
			t.Errorf("journal mode %q, %v", mode, err)
		}
		if err := conn.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
			t.Errorf("foreign keys %d, %v", foreignKeys, err)
		}
		for name, want := range map[string]os.FileMode{filepath.Dir(path): 0o700, path: 0o600, path + "-wal": 0o600, path + "-shm": 0o600} {
			checkMode(t, name, want)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenProtectsExistingFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "app.db")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkMode(t, dir, 0o755)
	checkMode(t, path, 0o600)
	checkMode(t, path+"-wal", 0o600)
	checkMode(t, path+"-shm", 0o600)
}

func checkMode(t *testing.T, name string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(name)
	if err != nil {
		t.Error(err)
	} else if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %o, want %o", name, got, want)
	}
}
