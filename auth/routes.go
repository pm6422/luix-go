package auth

import (
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/pm6422/luix-go/web"
)

// The addresses for signing in and out, the same in every application. CallbackPath and
// BackchannelLogoutPath, prefixed with the address of the application, are entered at the provider.
const (
	ConfigPath            = "/api/auth/config"
	LoginPath             = "/api/auth/login"
	CallbackPath          = "/api/auth/callback"
	LogoutPath            = "/api/auth/logout"
	BackchannelLogoutPath = "/api/auth/backchannel-logout"

	pathPrefix = "/api/auth/"
)

// signInConfig tells a page how to sign in.
type signInConfig struct {
	Mode         string  `json:"mode"`         // "oidc" or "local"
	OIDCLoginURL *string `json:"oidcLoginUrl"` // null in local mode
	OIDCOrigin   *string `json:"oidcOrigin"`   // where the logo of the provider is
	RolesManaged bool    `json:"rolesManaged"` // the provider assigns the roles, so they cannot be edited here
}

func (c signInConfig) handle(w http.ResponseWriter, _ *http.Request) {
	web.WriteJSON(w, http.StatusOK, c)
}

// RegisterRoutes registers everything needed to sign in and out with the provider. None of it
// requires a signed-in user. Signing out is the submission of a form, because it leads on to the provider.
func (h *OIDCHandler) RegisterRoutes(r chi.Router) {
	loginURL := LoginPath
	config := signInConfig{Mode: "oidc", OIDCLoginURL: &loginURL, RolesManaged: slices.Contains(h.cfg.Scopes, RolesScope)}
	if origin := web.Origin(h.cfg.IssuerURI); origin != "" {
		config.OIDCOrigin = &origin
	}
	r.Get(ConfigPath, config.handle)
	r.Get(LoginPath, h.HandleLogin)
	r.Get(CallbackPath, h.HandleCallback)
	r.Post(LogoutPath, h.HandleLogout)
	// The provider reports here that the user signed out of, or switched accounts in, another application.
	r.Post(BackchannelLogoutPath, h.HandleBackchannelLogout)
}

// RegisterRoutes registers everything needed to sign in and out with the local password.
func (h *LocalHandler) RegisterRoutes(r chi.Router) {
	r.Get(ConfigPath, signInConfig{Mode: "local"}.handle)
	r.Post(LoginPath, h.HandleLogin)
	r.Post(LogoutPath, LocalLogoutHandler(h.sm))
}

// RegisterDeveloperRoutes replaces the sign-in of an application that treats everybody as signed in
// during development.
func RegisterDeveloperRoutes(r chi.Router) {
	home := func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusSeeOther) }
	r.Get(ConfigPath, signInConfig{Mode: "local"}.handle)
	r.Get(LoginPath, home)
	r.Post(LogoutPath, home)
}
