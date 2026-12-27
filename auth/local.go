package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/web"
)

const (
	// DefaultLocalUsername is used when LocalConfig.Username is blank.
	DefaultLocalUsername = "admin"

	localSubjectPrefix  = "local:"
	sessionKeyLocalAuth = "auth.localCredential"
)

// ErrLocalPasswordRequired is returned when LocalConfig.Password is blank.
var ErrLocalPasswordRequired = errors.New("auth: local admin password is required")

// LocalConfig defines the single administrator of an application running without an OIDC provider.
type LocalConfig struct {
	Username string
	Password string

	// SecretKey enables RevokeStaleSessions. Sessions then store a keyed fingerprint of the
	// credentials, which cannot be used to guess the password without this key.
	SecretKey string
}

// LocalHandler signs in the configured administrator with a username and password.
type LocalHandler struct {
	username    string
	password    string
	fingerprint string // empty when SecretKey is not set
	acctSvc     *account.Service
	sm          *scs.SessionManager
	limiter     loginLimiter
}

// NewLocalHandler validates cfg and prepares the login handler.
func NewLocalHandler(cfg LocalConfig, sm *scs.SessionManager, acctSvc *account.Service) (*LocalHandler, error) {
	if strings.TrimSpace(cfg.Password) == "" {
		return nil, ErrLocalPasswordRequired
	}
	h := &LocalHandler{
		username: localUsername(cfg.Username),
		password: cfg.Password,
		acctSvc:  acctSvc,
		sm:       sm,
	}
	if strings.TrimSpace(cfg.SecretKey) != "" {
		mac := hmac.New(sha256.New, []byte(cfg.SecretKey))
		mac.Write([]byte(h.username + "\x00" + h.password))
		h.fingerprint = hex.EncodeToString(mac.Sum(nil))
	}
	return h, nil
}

// LocalSubject returns the account subject of the local administrator. Pass it to
// account.AdmitSubject so that sessions from an earlier OIDC setup stop working.
func LocalSubject(username string) string {
	return localSubjectPrefix + localUsername(username)
}

// HandleLogin accepts {"username","password"} as JSON and starts a session.
func (h *LocalHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if !h.limiter.allow(r.RemoteAddr, time.Now()) {
		w.Header().Set("Retry-After", "60")
		web.WriteError(w, http.StatusTooManyRequests, "TOO_MANY_ATTEMPTS", "Too many failed sign-in attempts; try again in a minute")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = web.DecodeOptionalJSON(r, &req)
	providedUser := strings.TrimSpace(req.Username)

	userMatch := constantTimeEquals(h.username, providedUser)
	passMatch := constantTimeEquals(h.password, req.Password)
	if !userMatch || !passMatch {
		h.limiter.fail(r.RemoteAddr, time.Now())
		slog.Warn("Rejected local login attempt.", "username", providedUser)
		web.WriteError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password")
		return
	}

	subject := LocalSubject(h.username)
	if _, err := h.acctSvc.UpsertLocalAdmin(r.Context(), subject, h.username); err != nil {
		slog.Error("Failed to upsert local admin user.", "err", err)
		web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to sign in")
		return
	}
	if err := h.sm.RenewToken(r.Context()); err != nil {
		slog.Error("Failed to renew session token.", "err", err)
		web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create session")
		return
	}
	h.sm.Put(r.Context(), SessionKeySubject, subject)
	if h.fingerprint != "" {
		h.sm.Put(r.Context(), sessionKeyLocalAuth, h.fingerprint)
	}

	slog.Info("The local administrator signed in.", "username", h.username)
	web.WriteJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

// RevokeStaleSessions ends local sessions created with a different username or password, so
// changing the password signs everyone out. Register it after the session middleware and before
// SessionSyncMiddleware. It does nothing unless LocalConfig.SecretKey is set.
func (h *LocalHandler) RevokeStaleSessions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.fingerprint != "" &&
			strings.HasPrefix(h.sm.GetString(r.Context(), SessionKeySubject), localSubjectPrefix) &&
			!constantTimeEquals(h.fingerprint, h.sm.GetString(r.Context(), sessionKeyLocalAuth)) {
			slog.Info("Revoking a local session created with previous credentials...")
			if err := h.sm.Destroy(r.Context()); err != nil {
				slog.Error("Failed to destroy stale session.", "err", err)
				web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify session")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ConfigHandler tells the sign-in page which mode is active. Pass the OIDC login URL, or an empty
// string for local mode.
func ConfigHandler(oidcLoginURL string) http.HandlerFunc {
	body := map[string]any{"mode": "local", "oidcLoginUrl": nil}
	if oidcLoginURL != "" {
		body = map[string]any{"mode": "oidc", "oidcLoginUrl": oidcLoginURL}
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		web.WriteJSON(w, http.StatusOK, body)
	}
}

func localUsername(username string) string {
	if u := strings.TrimSpace(username); u != "" {
		return u
	}
	return DefaultLocalUsername
}

func constantTimeEquals(expected, actual string) bool {
	a := sha256.Sum256([]byte(expected))
	b := sha256.Sum256([]byte(actual))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
