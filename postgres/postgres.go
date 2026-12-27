// Package postgres opens and migrates the PostgreSQL database of an application.
package postgres

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/pm6422/luix-go/env"
)

// URL returns DATABASE_URL, or else builds the address from POSTGRES_HOST, POSTGRES_PORT,
// POSTGRES_DB, POSTGRES_USER, POSTGRES_PASSWORD and POSTGRES_SSLMODE.
func URL(e *env.Env, database string) string {
	if raw := e.String("DATABASE_URL", ""); raw != "" {
		return raw
	}
	password := e.Secret("POSTGRES_PASSWORD", "")
	if password == "" {
		e.Problem("DATABASE_URL or POSTGRES_PASSWORD is required")
	}
	host := e.String("POSTGRES_HOST", "postgres")
	// The name of the container is unknown to a program that runs next to Docker during development.
	if host == "postgres" && e.String("APP_ENV", "dev") != "prod" && !inDocker() {
		host = "localhost"
	}
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(e.String("POSTGRES_USER", "postgres"), password),
		Host:   net.JoinHostPort(host, e.String("POSTGRES_PORT", "5432")),
		Path:   "/" + e.String("POSTGRES_DB", database),
	}
	if mode := e.String("POSTGRES_SSLMODE", ""); mode != "" {
		u.RawQuery = url.Values{"sslmode": {mode}}.Encode()
	}
	return u.String()
}

func inDocker() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

// Open connects to the database. It tries again for a few seconds, because the database may
// still be starting.
func Open(ctx context.Context, databaseURL string, maxConns int32) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("postgres: invalid database URL: %w", err)
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = 1
	cfg.MaxConnIdleTime = 2 * time.Minute
	cfg.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}

	delay := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		if err = pool.Ping(ctx); err == nil {
			return pool, nil
		}
		if attempt == 5 {
			break
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, fmt.Errorf("postgres: connect: %w", ctx.Err())
		case <-time.After(delay):
			delay *= 2
		}
	}
	pool.Close()
	return nil, fmt.Errorf("postgres: connect: %w", err)
}

// Migrate applies the scripts in db/migrations of the given file system that are still missing.
func Migrate(ctx context.Context, pool *pgxpool.Pool, migrations fs.FS) error {
	dir, err := fs.Sub(migrations, "db/migrations")
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	conn := stdlib.OpenDBFromPool(pool)
	defer func() { _ = conn.Close() }() // the pool stays open
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, dir)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("postgres: run migrations: %w", err)
	}
	return nil
}
