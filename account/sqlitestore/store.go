// Package sqlitestore implements account.Store on SQLite. It uses only database/sql, so the
// application chooses and imports the SQLite driver.
package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/id"
)

// Schema creates the account tables. Applications with their own migrations should copy it there.
// Timestamps are fixed-width UTC text, so they sort chronologically.
const Schema = `
CREATE TABLE IF NOT EXISTS app_user (
    id TEXT PRIMARY KEY,
    oidc_sub TEXT NOT NULL UNIQUE,
    email TEXT,
    display_name TEXT,
    picture_url TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    time_zone_id TEXT,
    time_format_id TEXT DEFAULT '24H',
    last_login_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_user_email ON app_user (LOWER(email));

CREATE TABLE IF NOT EXISTS app_user_role (
    user_id TEXT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);

CREATE INDEX IF NOT EXISTS idx_app_user_role_role ON app_user_role (role);
`

const timeLayout = "2006-01-02T15:04:05.000000Z"

const selectUser = `
	SELECT u.id, u.oidc_sub, COALESCE(u.email, ''), COALESCE(u.display_name, ''), u.picture_url,
	       u.enabled, u.time_zone_id, COALESCE(u.time_format_id, '24H'),
	       u.last_login_at, u.created_at, u.updated_at,
	       (SELECT json_group_array(r.role) FROM app_user_role r WHERE r.user_id = u.id)
	FROM app_user u `

// Store implements account.Store backed by SQLite.
type Store struct {
	db *sql.DB
}

var _ account.Store = (*Store)(nil)

// New constructs a SQLite-backed account store. The tables in Schema must already exist.
func New(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) FindByID(ctx context.Context, userID string) (*account.AppUser, error) {
	return s.findOne(ctx, `WHERE u.id = ?`, userID)
}

func (s *Store) FindBySubject(ctx context.Context, oidcSub string) (*account.AppUser, error) {
	return s.findOne(ctx, `WHERE u.oidc_sub = ?`, oidcSub)
}

func (s *Store) FindByEmailIgnoreCase(ctx context.Context, email string) (*account.AppUser, error) {
	return s.findOne(ctx, `WHERE LOWER(u.email) = LOWER(?) LIMIT 1`, email)
}

func (s *Store) FindAllOrderByCreatedAtAsc(ctx context.Context) ([]*account.AppUser, error) {
	rows, err := s.db.QueryContext(ctx, selectUser+`ORDER BY u.created_at ASC, u.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]*account.AppUser, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) Count(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_user`).Scan(&n)
	return n, err
}

func (s *Store) CountEnabledByRole(ctx context.Context, role string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM app_user u
		JOIN app_user_role r ON r.user_id = u.id
		WHERE u.enabled = 1 AND r.role = ?
	`, role).Scan(&n)
	return n, err
}

// Save inserts or updates the user by ID and replaces its roles in one transaction.
func (s *Store) Save(ctx context.Context, user *account.AppUser) (*account.AppUser, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Truncate(time.Microsecond)
	user.ID = id.EnsureID(user.ID)
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	user.UpdatedAt = now
	user.TimeFormatID = account.NormalizeTimeFormat(user.TimeFormatID)

	var lastLogin any
	if user.LastLoginAt != nil {
		lastLogin = formatTime(*user.LastLoginAt)
	}
	var createdAt timeValue
	err = tx.QueryRowContext(ctx, `
		INSERT INTO app_user (
			id, oidc_sub, email, display_name, picture_url, enabled,
			time_zone_id, time_format_id, last_login_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET
			oidc_sub       = excluded.oidc_sub,
			email          = excluded.email,
			display_name   = excluded.display_name,
			picture_url    = excluded.picture_url,
			enabled        = excluded.enabled,
			time_zone_id   = excluded.time_zone_id,
			time_format_id = excluded.time_format_id,
			last_login_at  = excluded.last_login_at,
			updated_at     = excluded.updated_at
		RETURNING created_at
	`,
		user.ID, user.OIDCSub, nullIfBlank(user.Email), nullIfBlank(user.DisplayName), user.PictureURL,
		user.Enabled, user.TimeZoneID, user.TimeFormatID, lastLogin,
		formatTime(user.CreatedAt), formatTime(user.UpdatedAt),
	).Scan(&createdAt)
	if err != nil {
		return nil, fmt.Errorf("account: upsert user: %w", err)
	}
	user.CreatedAt = createdAt.Time

	if _, err := tx.ExecContext(ctx, `DELETE FROM app_user_role WHERE user_id = ?`, user.ID); err != nil {
		return nil, fmt.Errorf("account: clear roles: %w", err)
	}
	roles := uniqueSortedRoles(user.Roles)
	for _, role := range roles {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_user_role (user_id, role) VALUES (?, ?)`, user.ID, role); err != nil {
			return nil, fmt.Errorf("account: insert role: %w", err)
		}
	}
	user.Roles = roles

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return user, nil
}

// DeleteByID removes the user and its roles. Roles are deleted explicitly because SQLite enforces
// ON DELETE CASCADE only on connections with the foreign_keys pragma enabled.
func (s *Store) DeleteByID(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_user_role WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_user WHERE id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) findOne(ctx context.Context, where string, arg any) (*account.AppUser, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, selectUser+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func scanUser(row interface{ Scan(dest ...any) error }) (*account.AppUser, error) {
	var (
		u                               account.AppUser
		lastLogin, createdAt, updatedAt timeValue
		roles                           string
	)
	err := row.Scan(
		&u.ID, &u.OIDCSub, &u.Email, &u.DisplayName, &u.PictureURL,
		&u.Enabled, &u.TimeZoneID, &u.TimeFormatID,
		&lastLogin, &createdAt, &updatedAt, &roles,
	)
	if err != nil {
		return nil, err
	}
	if lastLogin.Valid {
		u.LastLoginAt = &lastLogin.Time
	}
	u.CreatedAt = createdAt.Time
	u.UpdatedAt = updatedAt.Time
	if err := json.Unmarshal([]byte(roles), &u.Roles); err != nil {
		return nil, fmt.Errorf("account: decode roles: %w", err)
	}
	slices.Sort(u.Roles)
	return &u, nil
}

// timeValue scans a timestamp whether the driver returns text or, for columns the application
// declared as TIMESTAMP, a time.Time.
type timeValue struct {
	Time  time.Time
	Valid bool
}

func (t *timeValue) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*t = timeValue{}
		return nil
	case time.Time:
		*t = timeValue{Time: v.UTC(), Valid: true}
		return nil
	case []byte:
		return t.parse(string(v))
	case string:
		return t.parse(v)
	default:
		return fmt.Errorf("account: unsupported timestamp type %T", src)
	}
}

func (t *timeValue) parse(s string) error {
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return fmt.Errorf("account: parse timestamp: %w", err)
	}
	*t = timeValue{Time: parsed.UTC(), Valid: true}
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

func nullIfBlank(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func uniqueSortedRoles(in []string) []string {
	out := make([]string, 0, len(in))
	for _, role := range in {
		if trimmed := strings.TrimSpace(role); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
