package auth

import (
	"context"
	"net/http"

	"github.com/pm6422/luix-go/account"
)

const (
	SessionKeySubject  = "auth_subject"
	SessionKeyIDToken  = "auth_id_token"
	SessionKeyState    = "oidc_state"
	SessionKeyVerifier = "oidc_verifier"

	// SessionKeyProviderSID holds the provider's session ID (sid), which a back-channel logout names.
	SessionKeyProviderSID = "auth_provider_sid"
)

type contextKey struct{}

// WithUser attaches the live authenticated AppUser to ctx.
func WithUser(ctx context.Context, user *account.AppUser) context.Context {
	return context.WithValue(ctx, contextKey{}, user)
}

// UserFromContext retrieves the live authenticated AppUser from ctx, or nil.
func UserFromContext(ctx context.Context) *account.AppUser {
	if ctx == nil {
		return nil
	}
	u, _ := ctx.Value(contextKey{}).(*account.AppUser)
	return u
}

// UserFromRequest retrieves the live authenticated AppUser from r.Context(), or nil.
func UserFromRequest(r *http.Request) *account.AppUser {
	if r == nil {
		return nil
	}
	return UserFromContext(r.Context())
}
