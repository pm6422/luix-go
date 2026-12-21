package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/alexedwards/scs/v2"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pm6422/luix-go/account"
	"golang.org/x/oauth2"
)

// OIDCConfig defines Passport / Logto OIDC client settings.
type OIDCConfig struct {
	IssuerURI        string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	AppURL           string
	FailureErrorCode string
	Scopes           []string
}

// OIDCHandler handles Authorization Code + PKCE (S256) login, callback, and RP-initiated logout.
type OIDCHandler struct {
	cfg                OIDCConfig
	provider           *oidc.Provider
	verifier           *oidc.IDTokenVerifier
	oauth2Config       oauth2.Config
	endSessionEndpoint string
	sessionManager     *scs.SessionManager
	accountSvc         *account.Service
}

// NewOIDCHandler discovers OIDC metadata from cfg.IssuerURI and prepares login/logout handlers.
func NewOIDCHandler(ctx context.Context, cfg OIDCConfig, sm *scs.SessionManager, acctSvc *account.Service) (*OIDCHandler, error) {
	issuer := strings.TrimSpace(cfg.IssuerURI)
	clientID := strings.TrimSpace(cfg.ClientID)
	if issuer == "" {
		return nil, errors.New("auth: issuer URI is required for OIDC mode")
	}
	if clientID == "" {
		return nil, errors.New("auth: client ID is required for OIDC mode")
	}

	appURL := strings.TrimRight(strings.TrimSpace(cfg.AppURL), "/")
	if appURL == "" {
		return nil, errors.New("auth: app URL is required for OIDC mode")
	}
	cfg.AppURL = appURL
	if strings.TrimSpace(cfg.RedirectURI) == "" {
		cfg.RedirectURI = appURL + "/login/oauth2/code/passport"
	}
	if strings.TrimSpace(cfg.FailureErrorCode) == "" {
		cfg.FailureErrorCode = "auth_failed"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}

	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: discover OIDC provider %q: %w", issuer, err)
	}

	var meta struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&meta)

	oauthCfg := oauth2.Config{
		ClientID:     clientID,
		ClientSecret: strings.TrimSpace(cfg.ClientSecret),
		RedirectURL:  strings.TrimSpace(cfg.RedirectURI),
		Endpoint:     provider.Endpoint(),
		Scopes:       cfg.Scopes,
	}

	return &OIDCHandler{
		cfg:                cfg,
		provider:           provider,
		verifier:           provider.Verifier(&oidc.Config{ClientID: clientID}),
		oauth2Config:       oauthCfg,
		endSessionEndpoint: strings.TrimSpace(meta.EndSessionEndpoint),
		sessionManager:     sm,
		accountSvc:         acctSvc,
	}, nil
}

// HandleLogin redirects the browser to the OIDC provider with state + PKCE S256 challenge.
func (h *OIDCHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "failed to generate state", http.StatusInternalServerError)
		return
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "failed to generate pkce verifier", http.StatusInternalServerError)
		return
	}
	challenge := pkceS256(verifier)

	h.sessionManager.Put(r.Context(), SessionKeyState, state)
	h.sessionManager.Put(r.Context(), SessionKeyVerifier, verifier)
	h.sessionManager.Put(r.Context(), "oidc_pkce:"+state, verifier)

	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	}
	if prompt := strings.TrimSpace(r.URL.Query().Get("prompt")); prompt != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", prompt))
	}
	slog.Info("initiating OIDC login redirect", "host", r.Host, "redirectURI", h.cfg.RedirectURI)
	authURL := h.oauth2Config.AuthCodeURL(state, opts...)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleCallback validates state, exchanges the code using PKCE, verifies the ID token,
// syncs the user into the database, and establishes the persistent session.
func (h *OIDCHandler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if errParam := strings.TrimSpace(r.URL.Query().Get("error")); errParam != "" {
		slog.Warn("OIDC callback returned error", "error", errParam, "desc", r.URL.Query().Get("error_description"))
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	actualState := r.URL.Query().Get("state")
	expectedState := h.sessionManager.PopString(r.Context(), SessionKeyState)
	verifier := ""
	if actualState != "" {
		verifier = h.sessionManager.PopString(r.Context(), "oidc_pkce:"+actualState)
	}
	stateValid := verifier != ""
	if !stateValid {
		fallbackVerifier := h.sessionManager.PopString(r.Context(), SessionKeyVerifier)
		if expectedState != "" && subtle.ConstantTimeCompare([]byte(expectedState), []byte(actualState)) == 1 {
			stateValid = true
			verifier = fallbackVerifier
		}
	}

	if !stateValid {
		_, cookieErr := r.Cookie(h.sessionManager.Cookie.Name)
		slog.Warn("OIDC callback state mismatch",
			"host", r.Host,
			"hasSessionCookie", cookieErr == nil,
			"cookieName", h.sessionManager.Cookie.Name,
			"hasExpectedState", expectedState != "",
			"actualStateLen", len(actualState),
		)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	var exchangeOpts []oauth2.AuthCodeOption
	if verifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("code_verifier", verifier))
	}
	token, err := h.oauth2Config.Exchange(r.Context(), code, exchangeOpts...)
	if err != nil {
		slog.Error("OIDC token exchange failed", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		slog.Error("OIDC token response missing id_token")
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	idToken, err := h.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		slog.Error("OIDC id_token verification failed", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	var claims struct {
		Subject           string `json:"sub"`
		Email             string `json:"email"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Username          string `json:"username"`
		Picture           string `json:"picture"`
	}
	if err := idToken.Claims(&claims); err != nil {
		slog.Error("OIDC claim decode failed", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	if claims.Email == "" || claims.Name == "" || claims.Picture == "" {
		userInfo, err := h.provider.UserInfo(r.Context(), oauth2.StaticTokenSource(token))
		if err != nil {
			slog.Warn("OIDC UserInfo fetch failed; continuing with ID token claims", "sub", claims.Subject, "err", err)
		} else {
			var uiClaims struct {
				Email             string `json:"email"`
				Name              string `json:"name"`
				PreferredUsername string `json:"preferred_username"`
				Username          string `json:"username"`
				Picture           string `json:"picture"`
			}
			if err := userInfo.Claims(&uiClaims); err != nil {
				slog.Warn("OIDC UserInfo decode failed", "sub", claims.Subject, "err", err)
			} else {
				claims.Email = firstNonBlank(claims.Email, uiClaims.Email)
				claims.Name = firstNonBlank(claims.Name, uiClaims.Name)
				claims.PreferredUsername = firstNonBlank(claims.PreferredUsername, uiClaims.PreferredUsername)
				claims.Username = firstNonBlank(claims.Username, uiClaims.Username)
				claims.Picture = firstNonBlank(claims.Picture, uiClaims.Picture)
			}
		}
	}

	displayName := firstNonBlank(claims.Name, claims.PreferredUsername, claims.Username, claims.Email, claims.Subject)
	user, err := h.accountSvc.UpsertOIDCUser(r.Context(), account.OIDCClaims{
		Subject:     claims.Subject,
		Email:       claims.Email,
		DisplayName: displayName,
		Picture:     claims.Picture,
	})
	if err != nil {
		slog.Error("OIDC user sync failed", "sub", claims.Subject, "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}
	if !user.Enabled {
		slog.Warn("blocked sign-in for disabled OIDC user", "sub", user.OIDCSub, "email", user.Email)
		_ = h.sessionManager.Destroy(r.Context())
		h.redirectFailure(w, r, "account_disabled")
		return
	}

	if err := h.sessionManager.RenewToken(r.Context()); err != nil {
		slog.Error("failed to renew session token", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}
	h.sessionManager.Put(r.Context(), SessionKeySubject, user.OIDCSub)
	h.sessionManager.Put(r.Context(), SessionKeyIDToken, rawIDToken)
	slog.Info("OIDC sign-in succeeded", "sub", user.OIDCSub, "email", user.Email)

	http.Redirect(w, r, h.cfg.AppURL+"/", http.StatusFound)
}

// HandleLogout destroys the local session and performs RP-initiated logout when supported by the provider.
func (h *OIDCHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	idToken := h.sessionManager.GetString(r.Context(), SessionKeyIDToken)
	_ = h.sessionManager.Destroy(r.Context())
	clearCookie(w, h.sessionManager.Cookie.Name)
	clearCookie(w, "SESSION")
	clearCookie(w, "JSESSIONID")

	if h.endSessionEndpoint != "" {
		u, err := url.Parse(h.endSessionEndpoint)
		if err == nil {
			q := u.Query()
			q.Set("post_logout_redirect_uri", h.cfg.AppURL+"/")
			if idToken != "" {
				q.Set("id_token_hint", idToken)
			}
			u.RawQuery = q.Encode()
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}
	}
	http.Redirect(w, r, h.cfg.AppURL+"/", http.StatusFound)
}

// LocalLogoutHandler destroys the local session and redirects to "/".
func LocalLogoutHandler(sm *scs.SessionManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = sm.Destroy(r.Context())
		clearCookie(w, sm.Cookie.Name)
		clearCookie(w, "SESSION")
		clearCookie(w, "JSESSIONID")
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

func (h *OIDCHandler) redirectFailure(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, h.cfg.AppURL+"/?error="+url.QueryEscape(code), http.StatusFound)
}

func clearCookie(w http.ResponseWriter, name string) {
	if strings.TrimSpace(name) == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
