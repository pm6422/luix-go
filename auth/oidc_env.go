package auth

import (
	"slices"
	"strings"

	"github.com/pm6422/luix-go/env"
)

// RolesScope asks the provider for the roles it assigns. See account.AdmitRoles.
const RolesScope = "roles"

// OIDCFromEnv reads how to sign in at Luix Passport: OIDC_ISSUER_URI, OIDC_CLIENT_ID and
// OIDC_CLIENT_SECRET, which are required, and OIDC_SCOPES. The scopes the application needs are
// added when OIDC_SCOPES leaves them out. Missing variables are reported by e.Err.
//
// The application can start while the provider is unreachable; call DiscoverInBackground afterwards.
func OIDCFromEnv(e *env.Env, appURL string, needed ...string) OIDCConfig {
	cfg := OIDCConfig{
		// Kept as given: the issuer must match the provider's own spelling exactly.
		IssuerURI:     e.Required("OIDC_ISSUER_URI"),
		ClientID:      e.Required("OIDC_CLIENT_ID"),
		ClientSecret:  e.Required("OIDC_CLIENT_SECRET"),
		AppURL:        appURL,
		Scopes:        strings.Fields(e.String("OIDC_SCOPES", "openid profile email")),
		LazyDiscovery: true,
	}
	for _, scope := range needed {
		if !slices.Contains(cfg.Scopes, scope) {
			cfg.Scopes = append(cfg.Scopes, scope)
		}
	}
	return cfg
}
