package session

import (
	"net/http"
	"strings"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	DefaultCookieName      = "LUIX_SESSION"
	DefaultLifetime        = 30 * 24 * time.Hour
	DefaultCleanupInterval = 10 * time.Minute
)

// Config defines cookie and persistence settings for scs-backed sessions.
type Config struct {
	CookieName      string
	Lifetime        time.Duration
	IdleTimeout     time.Duration
	Secure          bool
	SameSite        http.SameSite
	CleanupInterval time.Duration
}

// NewPGXManager creates a PostgreSQL-backed scs SessionManager using the standard `sessions` table.
// Use NewManager for any other store.
func NewPGXManager(pool *pgxpool.Pool, cfg Config) *scs.SessionManager {
	cleanup := cfg.CleanupInterval
	if cleanup <= 0 {
		cleanup = DefaultCleanupInterval
	}
	return NewManager(pgxstore.NewWithCleanupInterval(pool, cleanup), cfg)
}

// NewManager creates a scs SessionManager backed by any scs.Store, such as a SQLite or Redis store.
// The caller owns the store, including its schema and expired-session cleanup, so cfg.CleanupInterval
// is not used here. A nil store falls back to scs's in-memory store.
func NewManager(store scs.Store, cfg Config) *scs.SessionManager {
	sm := scs.New()
	if store != nil {
		sm.Store = store
	}
	applyConfig(sm, cfg)
	return sm
}

// NewMemoryManager creates an in-memory scs SessionManager (useful for unit tests).
func NewMemoryManager(cfg Config) *scs.SessionManager {
	return NewManager(nil, cfg)
}

func applyConfig(sm *scs.SessionManager, cfg Config) {
	cookieName := strings.TrimSpace(cfg.CookieName)
	if cookieName == "" {
		cookieName = DefaultCookieName
	}
	lifetime := cfg.Lifetime
	if lifetime <= 0 {
		lifetime = DefaultLifetime
	}
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = lifetime
	}
	sameSite := cfg.SameSite
	if sameSite == 0 {
		sameSite = http.SameSiteLaxMode
	}

	sm.Lifetime = lifetime
	sm.IdleTimeout = idle
	sm.Cookie.Name = cookieName
	sm.Cookie.Path = "/"
	sm.Cookie.HttpOnly = true
	sm.Cookie.Persist = true
	sm.Cookie.Secure = cfg.Secure
	sm.Cookie.SameSite = sameSite
}
