package auth

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/pm6422/luix-go/web"
)

const (
	backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	maxLogoutTokenBody     = 64 << 10
	lateSweepDelay         = 5 * time.Second
	lateSweepTimeout       = 30 * time.Second
)

// HandleBackchannelLogout receives the logout token that the provider sends when its session ended, for example
// because the user signed out of another application, and ends the local sessions that came from it (OpenID Connect
// Back-Channel Logout 1.0). Register it for POST without authentication; the signed token is the proof.
//
// Only the browser that signed out is affected: tokens without a sid, which would mean every device of the user, are
// rejected. The session store must support iteration, as the scs stores do.
func (h *OIDCHandler) HandleBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoutTokenBody)
	rawToken := strings.TrimSpace(r.PostFormValue("logout_token"))
	if rawToken == "" {
		web.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "logout_token is required")
		return
	}
	client, err := h.resolveClient(r.Context())
	if err != nil {
		slog.Error("OIDC provider unavailable.", "err", err)
		web.WriteError(w, http.StatusServiceUnavailable, "PROVIDER_UNAVAILABLE", "Identity provider unavailable")
		return
	}

	var claims struct {
		SessionID string         `json:"sid"`
		Events    map[string]any `json:"events"`
		Nonce     *string        `json:"nonce"`
	}
	token, err := client.verifier.Verify(r.Context(), rawToken)
	if err == nil {
		err = token.Claims(&claims)
	}
	// The event and the missing nonce tell a logout token from an ID token, which has the same signer and audience.
	_, isLogout := claims.Events[backchannelLogoutEvent]
	if err != nil || !isLogout || claims.Nonce != nil || claims.SessionID == "" {
		slog.Warn("Rejected back-channel logout token.", "err", err)
		web.WriteError(w, http.StatusBadRequest, "INVALID_TOKEN", "Invalid logout token")
		return
	}

	count, err := destroyProviderSessions(r.Context(), h.sessionManager, claims.SessionID)
	if err != nil {
		slog.Error("Back-channel logout failed.", "err", err)
		web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to end sessions")
		return
	}
	slog.Info("Ended sessions after a back-channel logout.", "sessions", count)

	// A request that was already running can write its session back, so look once more.
	time.AfterFunc(lateSweepDelay, func() {
		ctx, cancel := context.WithTimeout(context.Background(), lateSweepTimeout)
		defer cancel()
		if _, err := destroyProviderSessions(ctx, h.sessionManager, claims.SessionID); err != nil {
			slog.Warn("Back-channel logout sweep failed.", "err", err)
		}
	})
	w.WriteHeader(http.StatusOK)
}

func destroyProviderSessions(ctx context.Context, sm *scs.SessionManager, sid string) (int, error) {
	count := 0
	err := sm.Iterate(ctx, func(ctx context.Context) error {
		if sm.GetString(ctx, SessionKeyProviderSID) != sid {
			return nil
		}
		count++
		return sm.Destroy(ctx)
	})
	return count, err
}
