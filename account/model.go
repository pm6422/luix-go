package account

import (
	"slices"
	"strings"
	"time"
)

const (
	DefaultTimeFormat = "24H"
	DefaultAdminRole  = "ROLE_ADMIN"
	DefaultViewerRole = "ROLE_VIEWER"
)

// AppUser maps directly to the unified `app_user` + `app_user_role` schema (PostgreSQL or SQLite).
type AppUser struct {
	ID           string     `json:"id"`
	OIDCSub      string     `json:"oidcSub"`
	Email        string     `json:"email"`
	DisplayName  string     `json:"displayName"`
	PictureURL   *string    `json:"pictureUrl"`
	Enabled      bool       `json:"enabled"`
	TimeZoneID   *string    `json:"timeZoneId"`
	TimeFormatID string     `json:"timeFormatId"`
	LastLoginAt  *time.Time `json:"lastLoginAt"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
	Roles        []string   `json:"roles"`
}

// HasRole reports whether the user holds the given role authority.
func (u *AppUser) HasRole(role string) bool {
	if u == nil {
		return false
	}
	return slices.Contains(u.Roles, role)
}

// EffectiveDisplayName returns DisplayName when non-blank, falling back to Email.
func (u *AppUser) EffectiveDisplayName() string {
	if u == nil {
		return ""
	}
	if strings.TrimSpace(u.DisplayName) != "" {
		return u.DisplayName
	}
	return u.Email
}

// OIDCClaims carries normalized identity claims returned by an OIDC provider.
type OIDCClaims struct {
	Subject     string
	Email       string
	DisplayName string
	Picture     string
	// EmailVerified is the provider's email_verified claim, or nil when it was not supplied.
	// Only true counts as verified.
	EmailVerified *bool
	// Roles is the provider's roles claim. Passport and Logto send it when the "roles" scope is requested.
	Roles []string
}

func (c OIDCClaims) hasVerifiedEmail() bool {
	return c.EmailVerified != nil && *c.EmailVerified
}

// Properties configures account auto-provisioning and RBAC rules.
type Properties struct {
	AdminRole          string
	DefaultRole        string
	AvailableRoles     []string
	SingleRole         bool
	AutoEnableNewUsers bool

	// Admit optionally decides who may sign in and with which roles. When set, it replaces the
	// "first user becomes admin" and AutoEnableNewUsers rules. It runs at sign-in and again on
	// every authenticated request, so it must be fast and must not perform I/O.
	Admit AdmissionFunc
}

func (p Properties) withDefaults() Properties {
	if strings.TrimSpace(p.AdminRole) == "" {
		p.AdminRole = DefaultAdminRole
	}
	if strings.TrimSpace(p.DefaultRole) == "" {
		p.DefaultRole = DefaultViewerRole
	}
	if len(p.AvailableRoles) == 0 {
		p.AvailableRoles = []string{p.AdminRole, p.DefaultRole}
	}
	return p
}

// UserPreferences is returned by PUT /api/accounts/user.
type UserPreferences struct {
	TimeZoneID   *string `json:"timeZoneId"`
	TimeFormatID string  `json:"timeFormatId"`
}

// UserSummary matches Java LuixUserManagementController.UserSummary JSON output.
type UserSummary struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	Email        string     `json:"email"`
	Name         string     `json:"name"`
	Picture      *string    `json:"picture"`
	RoleIds      []string   `json:"roleIds"`
	Enabled      bool       `json:"enabled"`
	LastSignInAt *time.Time `json:"lastSignInAt"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}

func toUserSummary(u *AppUser) UserSummary {
	roles := make([]string, len(u.Roles))
	copy(roles, u.Roles)
	display := u.EffectiveDisplayName()
	return UserSummary{
		ID:           u.ID,
		Username:     display,
		Email:        u.Email,
		Name:         display,
		Picture:      u.PictureURL,
		RoleIds:      roles,
		Enabled:      u.Enabled,
		LastSignInAt: u.LastLoginAt,
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}
}

// RoleOption matches Java LuixUserManagementController.RoleOption.
type RoleOption struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Label string `json:"label"`
}

// AvailableRolesResponse matches Java LuixUserManagementController.AvailableRolesResponse.
type AvailableRolesResponse struct {
	Roles      []RoleOption `json:"roles"`
	SingleRole bool         `json:"singleRole"`
}

// BatchOperationResult matches Java LuixUserManagementController.BatchOperationResult.
type BatchOperationResult struct {
	AffectedCount int `json:"affectedCount"`
}
