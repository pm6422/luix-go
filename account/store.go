package account

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pm6422/luix-go/id"
)

// Store defines persistence operations on `app_user` and `app_user_role`.
type Store interface {
	FindByID(ctx context.Context, userID string) (*AppUser, error)
	FindBySubject(ctx context.Context, oidcSub string) (*AppUser, error)
	FindByEmailIgnoreCase(ctx context.Context, email string) (*AppUser, error)
	FindAllOrderByCreatedAtAsc(ctx context.Context) ([]*AppUser, error)
	Count(ctx context.Context) (int64, error)
	CountEnabledByRole(ctx context.Context, role string) (int64, error)
	Save(ctx context.Context, user *AppUser) (*AppUser, error)
	DeleteByID(ctx context.Context, userID string) error
}

// PGXStore implements Store backed by PostgreSQL using pgxpool.
type PGXStore struct {
	pool *pgxpool.Pool
}

// NewPGXStore constructs a PostgreSQL-backed account Store.
func NewPGXStore(pool *pgxpool.Pool) *PGXStore {
	return &PGXStore{pool: pool}
}

const selectUserCols = `id, oidc_sub, COALESCE(email, ''), COALESCE(display_name, ''), picture_url, enabled, time_zone_id, COALESCE(time_format_id, '24H'), last_login_at, created_at, updated_at`

func (s *PGXStore) FindByID(ctx context.Context, userID string) (*AppUser, error) {
	u, err := s.scanOne(ctx, `SELECT `+selectUserCols+` FROM app_user WHERE id = $1`, userID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, nil
	}
	if err := s.loadRoles(ctx, []*AppUser{u}); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *PGXStore) FindBySubject(ctx context.Context, oidcSub string) (*AppUser, error) {
	u, err := s.scanOne(ctx, `SELECT `+selectUserCols+` FROM app_user WHERE oidc_sub = $1`, oidcSub)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, nil
	}
	if err := s.loadRoles(ctx, []*AppUser{u}); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *PGXStore) FindByEmailIgnoreCase(ctx context.Context, email string) (*AppUser, error) {
	u, err := s.scanOne(ctx, `SELECT `+selectUserCols+` FROM app_user WHERE LOWER(email) = LOWER($1) LIMIT 1`, email)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, nil
	}
	if err := s.loadRoles(ctx, []*AppUser{u}); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *PGXStore) FindAllOrderByCreatedAtAsc(ctx context.Context) ([]*AppUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+selectUserCols+` FROM app_user ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]*AppUser, 0)
	for rows.Next() {
		u, err := scanUserRow(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.loadRoles(ctx, users); err != nil {
		return nil, err
	}
	return users, nil
}

func (s *PGXStore) Count(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM app_user`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PGXStore) CountEnabledByRole(ctx context.Context, role string) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(DISTINCT u.id)
		FROM app_user u
		JOIN app_user_role r ON r.user_id = u.id
		WHERE u.enabled = TRUE AND r.role = $1
	`, role).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PGXStore) Save(ctx context.Context, user *AppUser) (*AppUser, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	user.ID = id.EnsureID(user.ID)
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	user.UpdatedAt = now
	user.TimeFormatID = NormalizeTimeFormat(user.TimeFormatID)

	var emailPtr, displayPtr *string
	if strings.TrimSpace(user.Email) != "" {
		e := user.Email
		emailPtr = &e
	}
	if strings.TrimSpace(user.DisplayName) != "" {
		d := user.DisplayName
		displayPtr = &d
	}

	var storedCreatedAt time.Time
	err = tx.QueryRow(ctx, `
		INSERT INTO app_user (
			id, oidc_sub, email, display_name, picture_url, enabled,
			time_zone_id, time_format_id, last_login_at, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (id) DO UPDATE SET
			oidc_sub       = EXCLUDED.oidc_sub,
			email          = EXCLUDED.email,
			display_name   = EXCLUDED.display_name,
			picture_url    = EXCLUDED.picture_url,
			enabled        = EXCLUDED.enabled,
			time_zone_id   = EXCLUDED.time_zone_id,
			time_format_id = EXCLUDED.time_format_id,
			last_login_at  = EXCLUDED.last_login_at,
			updated_at     = EXCLUDED.updated_at
		RETURNING created_at
	`,
		user.ID,
		user.OIDCSub,
		emailPtr,
		displayPtr,
		user.PictureURL,
		user.Enabled,
		user.TimeZoneID,
		user.TimeFormatID,
		user.LastLoginAt,
		user.CreatedAt,
		user.UpdatedAt,
	).Scan(&storedCreatedAt)
	if err != nil {
		return nil, fmt.Errorf("account: upsert user: %w", err)
	}
	user.CreatedAt = storedCreatedAt

	// Replace roles atomically.
	if _, err := tx.Exec(ctx, `DELETE FROM app_user_role WHERE user_id = $1`, user.ID); err != nil {
		return nil, fmt.Errorf("account: clear roles: %w", err)
	}
	uniqueRoles := dedupSortedRoles(user.Roles)
	for _, r := range uniqueRoles {
		if _, err := tx.Exec(ctx, `INSERT INTO app_user_role (user_id, role) VALUES ($1, $2) ON CONFLICT DO NOTHING`, user.ID, r); err != nil {
			return nil, fmt.Errorf("account: insert role: %w", err)
		}
	}
	user.Roles = uniqueRoles

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return user, nil
}

func (s *PGXStore) DeleteByID(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM app_user WHERE id = $1`, userID)
	return err
}

func (s *PGXStore) scanOne(ctx context.Context, query string, args ...any) (*AppUser, error) {
	u, err := scanUserRow(s.pool.QueryRow(ctx, query, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *PGXStore) loadRoles(ctx context.Context, users []*AppUser) error {
	if len(users) == 0 {
		return nil
	}
	ids := make([]string, len(users))
	byID := make(map[string]*AppUser, len(users))
	for i, u := range users {
		ids[i] = u.ID
		u.Roles = make([]string, 0)
		byID[u.ID] = u
	}

	rows, err := s.pool.Query(ctx, `SELECT user_id, role FROM app_user_role WHERE user_id = ANY($1) ORDER BY role ASC`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var uid, role string
		if err := rows.Scan(&uid, &role); err != nil {
			return err
		}
		if u, ok := byID[uid]; ok {
			u.Roles = append(u.Roles, role)
		}
	}
	return rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUserRow(r rowScanner) (*AppUser, error) {
	var u AppUser
	err := r.Scan(
		&u.ID,
		&u.OIDCSub,
		&u.Email,
		&u.DisplayName,
		&u.PictureURL,
		&u.Enabled,
		&u.TimeZoneID,
		&u.TimeFormatID,
		&u.LastLoginAt,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	u.Roles = make([]string, 0)
	return &u, nil
}

func dedupSortedRoles(in []string) []string {
	set := make(map[string]struct{}, len(in))
	for _, r := range in {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
