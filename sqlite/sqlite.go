// Package sqlite opens and migrates the SQLite database of an application.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // database driver
)

// Open opens the database, creating it when needed. The database holds sessions and secrets, so
// only the owner may read its files. An existing directory keeps its permissions.
func Open(ctx context.Context, path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	if err := protect(path); err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	// Pragmas belong to a connection, so they are set for each one the pool opens.
	// Write transactions take their lock at the start; upgrading later could deadlock.
	params := url.Values{
		"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(1)"},
		"_txlock": {"immediate"},
	}
	conn, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+params.Encode())
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	conn.SetMaxOpenConns(4)
	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	return conn, nil
}

// protect creates the file when needed and takes it away from other users. SQLite gives new
// companion files the same permissions; those left by an earlier run are changed here.
func protect(path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o077 == 0 {
			continue
		}
		if err := os.Chmod(name, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Migrate applies the scripts in db/migrations of the given file system that are still missing.
func Migrate(ctx context.Context, conn *sql.DB, migrations fs.FS) error {
	dir, err := fs.Sub(migrations, "db/migrations")
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, conn, dir)
	if err != nil {
		return fmt.Errorf("sqlite: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("sqlite: run migrations: %w", err)
	}
	return nil
}
