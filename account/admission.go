package account

import (
	"errors"
	"strings"
)

// ErrAccessDenied is returned when the admission policy rejects an OIDC identity.
var ErrAccessDenied = errors.New("account: access denied")

// Admission is the outcome of an AdmissionFunc.
type Admission struct {
	Allowed bool
	// Roles are assigned at sign-in, replacing the stored roles. When empty, existing users keep
	// their roles and new users receive Properties.DefaultRole.
	Roles []string
}

// AdmissionFunc decides whether an identity may sign in.
type AdmissionFunc func(claims OIDCClaims) Admission

// AdmitEmails admits only the listed emails (case-insensitive) and grants them roles.
// An empty list admits nobody. An email the provider does not report as verified is rejected.
func AdmitEmails(emails []string, roles ...string) AdmissionFunc {
	allowed := make(map[string]struct{}, len(emails))
	for _, email := range emails {
		if key := normalizeEmail(email); key != "" {
			allowed[key] = struct{}{}
		}
	}
	return func(claims OIDCClaims) Admission {
		if !claims.hasVerifiedEmail() {
			return Admission{}
		}
		if _, ok := allowed[normalizeEmail(claims.Email)]; !ok {
			return Admission{}
		}
		return Admission{Allowed: true, Roles: roles}
	}
}

// AdmitSubject admits only the account with this subject and grants it roles.
func AdmitSubject(subject string, roles ...string) AdmissionFunc {
	return func(claims OIDCClaims) Admission {
		if subject == "" || claims.Subject != subject {
			return Admission{}
		}
		return Admission{Allowed: true, Roles: roles}
	}
}

// IsAdmitted reports whether a stored user still passes the admission policy.
// It is always true when no policy is configured.
func (s *Service) IsAdmitted(user *AppUser) bool {
	if user == nil {
		return false
	}
	if s.props.Admit == nil {
		return true
	}
	verified := true // only verified emails are stored
	claims := OIDCClaims{Subject: user.OIDCSub, Email: user.Email, DisplayName: user.DisplayName, EmailVerified: &verified}
	if user.PictureURL != nil {
		claims.Picture = *user.PictureURL
	}
	return s.props.Admit(claims).Allowed
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
