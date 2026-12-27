package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pm6422/luix-go/account"
)

func TestBackchannelLogout(t *testing.T) {
	p := newFakeProvider(t)
	app := newTestApp(t, p, account.Properties{})

	signIn := func(sid string) []*http.Cookie {
		t.Helper()
		p.claims = map[string]any{"sub": "u1", "email": "a@example.com", "email_verified": true, "name": "A", "picture": "x", "sid": sid}
		cookies := app.signIn(t).Cookies()
		if got := app.get("/api/data", cookies...).StatusCode; got != http.StatusOK {
			t.Fatalf("sign-in with sid %q: status %d", sid, got)
		}
		return cookies
	}
	send := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/backchannel", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec.Code
	}
	laptop, phone, old := signIn("s1"), signIn("s2"), signIn("")
	event := map[string]any{backchannelLogoutEvent: map[string]any{}}

	rejected := map[string]string{
		"empty":          "",
		"garbage":        "x.y.z",
		"ID token":       p.sign(map[string]any{"sub": "u1", "sid": "s1"}),
		"with nonce":     p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event, "nonce": "n"}),
		"without sid":    p.sign(map[string]any{"sub": "u1", "events": event}),
		"other audience": p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event, "aud": "other"}),
		"other issuer":   p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event, "iss": "https://evil.example"}),
		"expired":        p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event, "exp": 1}),
	}
	for name, token := range rejected {
		if code := send(token); code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, code)
		}
	}
	if got := app.get("/api/data", laptop...).StatusCode; got != http.StatusOK {
		t.Fatalf("a rejected token ended the session: %d", got)
	}

	if code := send(p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event})); code != http.StatusOK {
		t.Fatalf("logout token: status %d", code)
	}
	if got := app.get("/api/data", laptop...).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("signed-out browser: status %d, want 401", got)
	}
	for name, cookies := range map[string][]*http.Cookie{"phone": phone, "session without sid": old} {
		if got := app.get("/api/data", cookies...).StatusCode; got != http.StatusOK {
			t.Errorf("%s must stay signed in, got %d", name, got)
		}
	}
	if code := send(p.sign(map[string]any{"sub": "u1", "sid": "s1", "events": event})); code != http.StatusOK {
		t.Fatalf("a repeated logout token must succeed, got %d", code)
	}
}
