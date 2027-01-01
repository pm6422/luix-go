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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pm6422/luix-go/account"
	"golang.org/x/oauth2"
)

const (
	discoveryTimeout  = 10 * time.Second
	discoveryCooldown = 5 * time.Second

	errLoginRequired = "login_required"
)

var (
	languageTag = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)
	themes      = []string{"dark", "light", "system"}
)

// OIDCConfig defines Luix Passport OIDC client settings.
type OIDCConfig struct {
	IssuerURI        string
	ClientID         string
	ClientSecret     string
	RedirectURI      string // AppURL + CallbackPath when empty
	AppURL           string
	FailureErrorCode string
	Scopes           []string

	// LazyDiscovery lets the application start while the provider is unreachable. Metadata is then
	// fetched on first use and retried on later requests until it succeeds.
	LazyDiscovery bool
}

// OIDCHandler handles Authorization Code + PKCE (S256) login, callback, and RP-initiated logout.
type OIDCHandler struct {
	cfg            OIDCConfig
	sessionManager *scs.SessionManager
	accountSvc     *account.Service

	mu            sync.Mutex
	client        *oidcClient
	lastFailure   error
	lastFailureAt time.Time
}

// oidcClient holds everything derived from the provider's discovery document.
type oidcClient struct {
	provider           *oidc.Provider
	verifier           *oidc.IDTokenVerifier
	oauth2Config       oauth2.Config
	endSessionEndpoint string
}

// NewOIDCHandler validates cfg and prepares login/logout handlers. It discovers OIDC metadata from
// cfg.IssuerURI immediately and fails if that fails, unless cfg.LazyDiscovery is set.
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
	cfg.IssuerURI = issuer
	cfg.ClientID = clientID
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.RedirectURI = strings.TrimSpace(cfg.RedirectURI)
	cfg.AppURL = appURL
	if cfg.RedirectURI == "" {
		cfg.RedirectURI = appURL + CallbackPath
	}
	if strings.TrimSpace(cfg.FailureErrorCode) == "" {
		cfg.FailureErrorCode = "authentication_failed"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}

	h := &OIDCHandler{cfg: cfg, sessionManager: sm, accountSvc: acctSvc}
	if !cfg.LazyDiscovery {
		client, err := discover(ctx, cfg)
		if err != nil {
			return nil, err
		}
		h.client = client
	}
	return h, nil
}

// Discover fetches the provider metadata unless it is already loaded. With LazyDiscovery, call it in
// the background after startup so the first sign-in does not have to wait.
func (h *OIDCHandler) Discover(ctx context.Context) error {
	_, err := h.resolveClient(ctx)
	return err
}

// DiscoverInBackground runs Discover without waiting for it. A failure is only logged, because the
// next sign-in tries again; everything that needs no new sign-in keeps working meanwhile.
func (h *OIDCHandler) DiscoverInBackground(ctx context.Context) {
	go func() {
		if err := h.Discover(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("The identity provider is not reachable yet; it is tried again at the next sign-in.", "err", err)
		}
	}()
}

// resolveClient returns the discovered client. Concurrent callers share one attempt, and callers
// arriving within discoveryCooldown of a failure get that failure back without another request.
func (h *OIDCHandler) resolveClient(ctx context.Context) (*oidcClient, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.client != nil {
		return h.client, nil
	}
	if h.lastFailure != nil && time.Since(h.lastFailureAt) < discoveryCooldown {
		return nil, h.lastFailure
	}

	// Other callers wait on this attempt, so one browser disconnecting must not fail it.
	attemptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)
	defer cancel()
	client, err := discover(attemptCtx, h.cfg)
	if err != nil {
		h.lastFailure, h.lastFailureAt = err, time.Now()
		return nil, err
	}
	h.client, h.lastFailure = client, nil
	return client, nil
}

func discover(ctx context.Context, cfg OIDCConfig) (*oidcClient, error) {
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURI)
	if err != nil {
		return nil, fmt.Errorf("auth: discover OIDC provider %q: %w", cfg.IssuerURI, err)
	}

	var meta struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&meta)

	return &oidcClient{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth2Config: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURI,
			Endpoint:     provider.Endpoint(),
			Scopes:       cfg.Scopes,
		},
		endSessionEndpoint: strings.TrimSpace(meta.EndSessionEndpoint),
	}, nil
}

// HandleLogin redirects the browser to the OIDC provider with state + PKCE S256 challenge.
func (h *OIDCHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	client, err := h.resolveClient(r.Context())
	if err != nil {
		slog.Error("OIDC provider unavailable.", "err", err)
		h.redirectFailure(w, r, "provider_unavailable")
		return
	}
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
	// The sign-in page of Passport looks like the application: ui_locales is standard, theme is its own parameter.
	if lang := strings.TrimSpace(r.URL.Query().Get("lang")); languageTag.MatchString(lang) {
		opts = append(opts, oauth2.SetAuthURLParam("ui_locales", lang))
	}
	if theme := r.URL.Query().Get("theme"); slices.Contains(themes, theme) {
		opts = append(opts, oauth2.SetAuthURLParam("theme", theme))
	}
	slog.Info("Redirecting to the OIDC sign-in...", "host", r.Host, "redirectURI", h.cfg.RedirectURI)
	authURL := client.oauth2Config.AuthCodeURL(state, opts...)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleCallback validates state, exchanges the code using PKCE, verifies the ID token,
// syncs the user into the database, and establishes the persistent session.
func (h *OIDCHandler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if errParam := strings.TrimSpace(r.URL.Query().Get("error")); errParam != "" {
		if errParam == errLoginRequired {
			// The answer to prompt=none when nobody is signed in at the provider: not a failure, show the page as a guest.
			h.sessionManager.Remove(r.Context(), "oidc_pkce:"+r.URL.Query().Get("state"))
			http.Redirect(w, r, h.cfg.AppURL+"/", http.StatusFound)
			return
		}
		slog.Warn("OIDC callback returned error.", "error", errParam, "desc", r.URL.Query().Get("error_description"))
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
		slog.Warn("OIDC callback state mismatch.",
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

	client, err := h.resolveClient(r.Context())
	if err != nil {
		slog.Error("OIDC provider unavailable.", "err", err)
		h.redirectFailure(w, r, "provider_unavailable")
		return
	}

	var exchangeOpts []oauth2.AuthCodeOption
	if verifier != "" {
		exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("code_verifier", verifier))
	}
	token, err := client.oauth2Config.Exchange(r.Context(), code, exchangeOpts...)
	if err != nil {
		slog.Error("OIDC token exchange failed.", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		slog.Error("OIDC token response missing id_token.")
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	idToken, err := client.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		slog.Error("OIDC id_token verification failed.", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	var claims struct {
		Subject           string `json:"sub"`
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Username          string `json:"username"`
		Picture           string `json:"picture"`
		Roles             any    `json:"roles"`
		SessionID         string `json:"sid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		slog.Error("OIDC claim decode failed.", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}

	rolesMissing := claims.Roles == nil && slices.Contains(h.cfg.Scopes, RolesScope)
	if claims.Email == "" || claims.EmailVerified == nil || claims.Name == "" || claims.Picture == "" || rolesMissing {
		userInfo, err := client.provider.UserInfo(r.Context(), oauth2.StaticTokenSource(token))
		if err != nil {
			slog.Warn("OIDC UserInfo fetch failed; continuing with ID token claims.", "sub", claims.Subject, "err", err)
		} else {
			var uiClaims struct {
				Email             string `json:"email"`
				EmailVerified     any    `json:"email_verified"`
				Name              string `json:"name"`
				PreferredUsername string `json:"preferred_username"`
				Username          string `json:"username"`
				Picture           string `json:"picture"`
				Roles             any    `json:"roles"`
			}
			if err := userInfo.Claims(&uiClaims); err != nil {
				slog.Warn("OIDC UserInfo decode failed.", "sub", claims.Subject, "err", err)
			} else {
				// email_verified only applies to the email it was sent with.
				if strings.TrimSpace(claims.Email) == "" ||
					(claims.EmailVerified == nil && strings.EqualFold(claims.Email, uiClaims.Email)) {
					claims.EmailVerified = uiClaims.EmailVerified
				}
				claims.Email = firstNonBlank(claims.Email, uiClaims.Email)
				claims.Name = firstNonBlank(claims.Name, uiClaims.Name)
				claims.PreferredUsername = firstNonBlank(claims.PreferredUsername, uiClaims.PreferredUsername)
				claims.Username = firstNonBlank(claims.Username, uiClaims.Username)
				claims.Picture = firstNonBlank(claims.Picture, uiClaims.Picture)
				if claims.Roles == nil {
					claims.Roles = uiClaims.Roles
				}
			}
		}
	}

	displayName := firstNonBlank(claims.Name, claims.PreferredUsername, claims.Username, claims.Email, claims.Subject)
	user, err := h.accountSvc.UpsertOIDCUser(r.Context(), account.OIDCClaims{
		Subject:     claims.Subject,
		Email:       claims.Email,
		DisplayName: displayName,
		Picture:     claims.Picture,

		EmailVerified: parseBoolClaim(claims.EmailVerified),
		Roles:         parseStringsClaim(claims.Roles),
	})
	if errors.Is(err, account.ErrAccessDenied) {
		slog.Warn("Blocked sign-in by admission policy.", "sub", claims.Subject, "email", claims.Email)
		_ = h.sessionManager.Destroy(r.Context())
		h.redirectFailure(w, r, "access_denied")
		return
	}
	if err != nil {
		slog.Error("OIDC user sync failed.", "sub", claims.Subject, "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}
	if !user.Enabled {
		slog.Warn("Blocked sign-in for disabled OIDC user.", "sub", user.OIDCSub, "email", user.Email)
		_ = h.sessionManager.Destroy(r.Context())
		h.redirectFailure(w, r, "account_disabled")
		return
	}

	if err := h.sessionManager.RenewToken(r.Context()); err != nil {
		slog.Error("Failed to renew session token.", "err", err)
		h.redirectFailure(w, r, h.cfg.FailureErrorCode)
		return
	}
	h.sessionManager.Put(r.Context(), SessionKeySubject, user.OIDCSub)
	h.sessionManager.Put(r.Context(), SessionKeyIDToken, rawIDToken)
	h.sessionManager.Put(r.Context(), SessionKeyProviderSID, claims.SessionID)
	slog.Info("OIDC sign-in succeeded.", "sub", user.OIDCSub, "email", user.Email)

	http.Redirect(w, r, h.cfg.AppURL+"/", http.StatusFound)
}

// HandleLogout destroys the local session and performs RP-initiated logout when supported by the provider.
func (h *OIDCHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	idToken := h.sessionManager.GetString(r.Context(), SessionKeyIDToken)
	_ = h.sessionManager.Destroy(r.Context())
	clearCookie(w, h.sessionManager.Cookie.Name)
	clearCookie(w, "SESSION")
	clearCookie(w, "JSESSIONID")

	client, err := h.resolveClient(r.Context())
	if err != nil {
		slog.Warn("OIDC provider unavailable; signed out locally only.", "err", err)
	} else if client.endSessionEndpoint != "" {
		u, err := url.Parse(client.endSessionEndpoint)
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

// parseBoolClaim reads a boolean claim that some providers encode as a string.
// It returns nil when the claim is absent or not a boolean.
func parseBoolClaim(raw any) *bool {
	switch v := raw.(type) {
	case bool:
		return &v
	case string:
		if parsed, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return &parsed
		}
	}
	return nil
}

// parseStringsClaim accepts an array of strings or a single string.
func parseStringsClaim(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
