package auth

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/alexedwards/scs/v2"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/web"
)

// SessionSyncMiddleware resolves the authenticated user from the live database on every request.
// Disabled or deleted users, and users the admission policy no longer allows, immediately have their session destroyed and receive 401 JSON (for API paths)
// or a redirect to disabledRedirectURL.
func SessionSyncMiddleware(sm *scs.SessionManager, acctSvc *account.Service, apiPrefix, disabledRedirectURL string) func(http.Handler) http.Handler {
	if apiPrefix == "" {
		apiPrefix = "/api/"
	}
	if disabledRedirectURL == "" {
		disabledRedirectURL = "/?error=account_disabled"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sub := sm.GetString(r.Context(), SessionKeySubject)
			if strings.TrimSpace(sub) == "" {
				next.ServeHTTP(w, r)
				return
			}

			user, err := acctSvc.ResolveBySubject(r.Context(), sub)
			if err != nil {
				slog.Error("Failed to look up the user of a session.", "sub", sub, "err", err)
				web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify session")
				return
			}
			if user == nil || !user.Enabled || !acctSvc.IsAdmitted(user) {
				slog.Info("Revoking the session of a missing, disabled or no longer admitted user...", "sub", sub)
				_ = sm.Destroy(r.Context())
				if strings.HasPrefix(r.URL.Path, apiPrefix) {
					web.WriteJSON(w, http.StatusUnauthorized, map[string]string{
						"error":   "account_disabled",
						"message": "User account is disabled",
					})
					return
				}
				// Allow public auth/static endpoints to continue cleanly after session destruction.
				if strings.HasPrefix(r.URL.Path, "/open-api/") ||
					strings.HasPrefix(r.URL.Path, "/assets/") ||
					strings.HasPrefix(r.URL.Path, "/images/") ||
					r.URL.Path == "/logout" {
					next.ServeHTTP(w, r)
					return
				}
				http.Redirect(w, r, disabledRedirectURL, http.StatusFound)
				return
			}

			ctx := WithUser(r.Context(), user)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAuth enforces that a live authenticated AppUser is present on the request context.
func RequireAuth(apiPrefix, redirectURL string) func(http.Handler) http.Handler {
	if apiPrefix == "" {
		apiPrefix = "/api/"
	}
	if redirectURL == "" {
		redirectURL = "/"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if UserFromRequest(r) == nil {
				if strings.HasPrefix(r.URL.Path, apiPrefix) {
					web.WriteError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole enforces authentication and membership in the specified role authority.
func RequireRole(role, apiPrefix, redirectURL string) func(http.Handler) http.Handler {
	if apiPrefix == "" {
		apiPrefix = "/api/"
	}
	if redirectURL == "" {
		redirectURL = "/"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := UserFromRequest(r)
			if user == nil {
				if strings.HasPrefix(r.URL.Path, apiPrefix) {
					web.WriteError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}
			if !user.HasRole(role) {
				if strings.HasPrefix(r.URL.Path, apiPrefix) {
					web.WriteError(w, http.StatusForbidden, "ACCESS_DENIED", "Access denied")
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
