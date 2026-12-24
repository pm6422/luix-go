package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pm6422/luix-go/tz"
)

var (
	ErrUserNotFound    = errors.New("account: user not found")
	ErrInvalidArgument = errors.New("account: invalid argument")
)

// ValidationError represents a 400 Bad Request validation failure.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }
func (e *ValidationError) Unwrap() error { return ErrInvalidArgument }

// Service implements account provisioning, display preferences, and guarded admin user management.
type Service struct {
	store Store
	props Properties
}

// NewService constructs a Service with the provided Store and Properties.
func NewService(store Store, props Properties) *Service {
	return &Service{
		store: store,
		props: props.withDefaults(),
	}
}

func (s *Service) Properties() Properties {
	return s.props
}

// ResolveBySubject looks up a user by OIDC subject.
func (s *Service) ResolveBySubject(ctx context.Context, subject string) (*AppUser, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, nil
	}
	return s.store.FindBySubject(ctx, subject)
}

// UpsertOIDCUser synchronizes OIDC claims into `app_user` / `app_user_role`.
// Without an admission policy, the very first user on an empty table is enabled and granted AdminRole.
// With Properties.Admit set, rejected identities return ErrAccessDenied and nothing is written.
// An email is matched against existing accounts and stored only when the provider reports it as verified.
func (s *Service) UpsertOIDCUser(ctx context.Context, claims OIDCClaims) (*AppUser, error) {
	var admission Admission
	if s.props.Admit != nil {
		if admission = s.props.Admit(claims); !admission.Allowed {
			return nil, ErrAccessDenied
		}
	}

	// Anyone could claim someone else's account with an unverified email, so treat it as absent.
	if !claims.hasVerifiedEmail() {
		claims.Email = ""
	}

	now := time.Now().UTC()
	var existing *AppUser
	var err error
	if strings.TrimSpace(claims.Subject) != "" {
		existing, err = s.store.FindBySubject(ctx, claims.Subject)
		if err != nil {
			return nil, err
		}
	}
	if existing == nil && strings.TrimSpace(claims.Email) != "" {
		existing, err = s.store.FindByEmailIgnoreCase(ctx, claims.Email)
		if err != nil {
			return nil, err
		}
	}

	if existing == nil {
		roles, enabled, err := s.newUserAccess(ctx, admission)
		if err != nil {
			return nil, err
		}
		var picPtr *string
		if strings.TrimSpace(claims.Picture) != "" {
			p := claims.Picture
			picPtr = &p
		}
		created := &AppUser{
			OIDCSub:      claims.Subject,
			Email:        claims.Email,
			DisplayName:  claims.DisplayName,
			PictureURL:   picPtr,
			Enabled:      enabled,
			TimeFormatID: DefaultTimeFormat,
			LastLoginAt:  &now,
			Roles:        roles,
		}
		return s.store.Save(ctx, created)
	}

	if strings.TrimSpace(claims.Subject) != "" {
		existing.OIDCSub = claims.Subject
	}
	if strings.TrimSpace(claims.Email) != "" {
		existing.Email = claims.Email
	}
	if strings.TrimSpace(claims.DisplayName) != "" {
		existing.DisplayName = claims.DisplayName
	}
	if strings.TrimSpace(claims.Picture) != "" {
		p := claims.Picture
		existing.PictureURL = &p
	}
	if len(admission.Roles) > 0 {
		existing.Roles = slices.Clone(admission.Roles)
	}
	existing.LastLoginAt = &now
	return s.store.Save(ctx, existing)
}

// newUserAccess returns the initial roles and enabled state of a user signing in for the first time.
func (s *Service) newUserAccess(ctx context.Context, admission Admission) ([]string, bool, error) {
	if admission.Allowed {
		if len(admission.Roles) > 0 {
			return slices.Clone(admission.Roles), true, nil
		}
		return []string{s.props.DefaultRole}, true, nil
	}
	count, err := s.store.Count(ctx)
	if err != nil {
		return nil, false, err
	}
	if count == 0 {
		return []string{s.props.AdminRole}, true, nil
	}
	return []string{s.props.DefaultRole}, s.props.AutoEnableNewUsers, nil
}

// UpsertLocalAdmin ensures the standalone local admin account exists and holds AdminRole.
func (s *Service) UpsertLocalAdmin(ctx context.Context, subject, username string) (*AppUser, error) {
	now := time.Now().UTC()
	user, err := s.store.FindBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		user = &AppUser{
			OIDCSub:      subject,
			Email:        username + "@local",
			DisplayName:  username,
			TimeFormatID: DefaultTimeFormat,
			Roles:        []string{s.props.AdminRole},
		}
	}
	user.DisplayName = username
	if strings.TrimSpace(user.Email) == "" {
		user.Email = username + "@local"
	}
	user.Enabled = true
	user.LastLoginAt = &now
	if !user.HasRole(s.props.AdminRole) {
		user.Roles = append(user.Roles, s.props.AdminRole)
	}
	return s.store.Save(ctx, user)
}

// UpdatePreferences updates a user's preferred IANA timezone and time format.
func (s *Service) UpdatePreferences(ctx context.Context, subject, timeZoneID, timeFormatID string) (UserPreferences, error) {
	if strings.TrimSpace(subject) == "" {
		return UserPreferences{}, &ValidationError{Message: "Authenticated user not found"}
	}
	var tzPtr *string
	if strings.TrimSpace(timeZoneID) != "" {
		loc, err := tz.ParseValidZone(timeZoneID)
		if err != nil {
			return UserPreferences{}, &ValidationError{Message: fmt.Sprintf("Unsupported timezone: %s", strings.TrimSpace(timeZoneID))}
		}
		idStr := loc.String()
		tzPtr = &idStr
	}
	normFmt := NormalizeTimeFormat(timeFormatID)

	user, err := s.store.FindBySubject(ctx, subject)
	if err != nil {
		return UserPreferences{}, err
	}
	if user == nil {
		return UserPreferences{}, &ValidationError{Message: "User not found: " + subject}
	}
	user.TimeZoneID = tzPtr
	user.TimeFormatID = normFmt
	if _, err := s.store.Save(ctx, user); err != nil {
		return UserPreferences{}, err
	}
	return UserPreferences{
		TimeZoneID:   tzPtr,
		TimeFormatID: normFmt,
	}, nil
}

// ListUsers returns all users ordered by created_at ASC.
func (s *Service) ListUsers(ctx context.Context) ([]*AppUser, error) {
	return s.store.FindAllOrderByCreatedAtAsc(ctx)
}

// FindByIDOrEmail resolves a user by ID first, then case-insensitive email.
func (s *Service) FindByIDOrEmail(ctx context.Context, identifier string) (*AppUser, error) {
	trimmed := strings.TrimSpace(identifier)
	if trimmed == "" {
		return nil, nil
	}
	u, err := s.store.FindByID(ctx, trimmed)
	if err != nil {
		return nil, err
	}
	if u != nil {
		return u, nil
	}
	return s.store.FindByEmailIgnoreCase(ctx, trimmed)
}

// UpdateUser updates roles and/or enabled state with AdminUserGuard checks.
func (s *Service) UpdateUser(ctx context.Context, actingSubject, identifier string, targetRoles []string, targetEnabled *bool) (*AppUser, error) {
	target, err := s.FindByIDOrEmail(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if target == nil {
		return nil, &ValidationError{Message: "User not found: " + identifier}
	}

	var validatedRoles []string
	if targetRoles != nil {
		validatedRoles, err = s.validateRoles(targetRoles)
		if err != nil {
			return nil, err
		}
		if err := AssertCanUpdateRoles(target, validatedRoles, actingSubject, s.props.AdminRole, func() (int64, error) {
			return s.store.CountEnabledByRole(ctx, s.props.AdminRole)
		}); err != nil {
			return nil, err
		}
	}

	if targetEnabled != nil {
		if err := AssertCanSetEnabled(target, *targetEnabled, actingSubject, s.props.AdminRole, func() (int64, error) {
			return s.store.CountEnabledByRole(ctx, s.props.AdminRole)
		}); err != nil {
			return nil, err
		}
	}

	if validatedRoles != nil {
		target.Roles = validatedRoles
	}
	if targetEnabled != nil {
		target.Enabled = *targetEnabled
	}
	return s.store.Save(ctx, target)
}

// DeleteUser removes a user after passing AdminUserGuard checks.
func (s *Service) DeleteUser(ctx context.Context, actingSubject, identifier string) error {
	target, err := s.FindByIDOrEmail(ctx, identifier)
	if err != nil {
		return err
	}
	if target == nil {
		return &ValidationError{Message: "User not found: " + identifier}
	}
	if err := AssertCanDelete(target, actingSubject, s.props.AdminRole, func() (int64, error) {
		return s.store.CountEnabledByRole(ctx, s.props.AdminRole)
	}); err != nil {
		return err
	}
	return s.store.DeleteByID(ctx, target.ID)
}

// BatchUpdateEnabled updates enabled state for multiple users with guard checks.
func (s *Service) BatchUpdateEnabled(ctx context.Context, actingSubject string, identifiers []string, enabled bool) (int, error) {
	unique := normalizeIdentifiers(identifiers)
	if len(unique) == 0 {
		return 0, &ValidationError{Message: "At least one user identifier is required"}
	}
	updated := 0
	for _, identifier := range unique {
		target, err := s.FindByIDOrEmail(ctx, identifier)
		if err != nil {
			return updated, err
		}
		if target == nil {
			return updated, &ValidationError{Message: "User not found: " + identifier}
		}
		if err := AssertCanSetEnabled(target, enabled, actingSubject, s.props.AdminRole, func() (int64, error) {
			return s.store.CountEnabledByRole(ctx, s.props.AdminRole)
		}); err != nil {
			return updated, err
		}
		if target.Enabled != enabled {
			target.Enabled = enabled
			if _, err := s.store.Save(ctx, target); err != nil {
				return updated, err
			}
		}
		updated++
	}
	return updated, nil
}

// BatchDeleteUsers deletes multiple users with guard checks.
func (s *Service) BatchDeleteUsers(ctx context.Context, actingSubject string, identifiers []string) (int, error) {
	unique := normalizeIdentifiers(identifiers)
	if len(unique) == 0 {
		return 0, &ValidationError{Message: "At least one user identifier is required"}
	}
	deleted := 0
	for _, identifier := range unique {
		target, err := s.FindByIDOrEmail(ctx, identifier)
		if err != nil {
			return deleted, err
		}
		if target == nil {
			return deleted, &ValidationError{Message: "User not found: " + identifier}
		}
		if err := AssertCanDelete(target, actingSubject, s.props.AdminRole, func() (int64, error) {
			return s.store.CountEnabledByRole(ctx, s.props.AdminRole)
		}); err != nil {
			return deleted, err
		}
		if err := s.store.DeleteByID(ctx, target.ID); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func (s *Service) validateRoles(requested []string) ([]string, error) {
	normalized := make([]string, 0, len(requested))
	for _, r := range requested {
		role := normalizeRoleToken(r)
		if role == "" {
			continue
		}
		if len(s.props.AvailableRoles) > 0 && !slices.Contains(s.props.AvailableRoles, role) {
			return nil, &ValidationError{Message: "Unsupported role: " + role}
		}
		if !slices.Contains(normalized, role) {
			normalized = append(normalized, role)
		}
	}
	if len(normalized) == 0 {
		return nil, &ValidationError{Message: "At least one valid role is required"}
	}
	if s.props.SingleRole && len(normalized) > 1 {
		return nil, &ValidationError{Message: "Only a single role is permitted per user"}
	}
	return normalized, nil
}

func normalizeIdentifiers(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

// NormalizeTimeFormat normalizes timeFormatId to "24H", "12H", or "ISO".
func NormalizeTimeFormat(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "12H":
		return "12H"
	case "ISO":
		return "ISO"
	default:
		return DefaultTimeFormat
	}
}

func normalizeRoleToken(raw string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "ROLE_") {
		return trimmed
	}
	return "ROLE_" + trimmed
}
