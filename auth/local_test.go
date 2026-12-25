package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alexedwards/scs/v2"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/session"
)

func newLocalApp(t *testing.T, cfg LocalConfig, sm *scs.SessionManager, store account.Store) http.Handler {
	t.Helper()
	svc := account.NewService(store, account.Properties{
		Admit: account.AdmitSubject(LocalSubject(cfg.Username), account.DefaultAdminRole),
	})
	h, err := NewLocalHandler(cfg, sm, svc)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /open-api/auth/login", h.HandleLogin)
	mux.HandleFunc("GET /oidc-session", func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), SessionKeySubject, "oidc-user")
	})
	mux.Handle("GET /api/me", RequireRole(account.DefaultAdminRole, "/api/", "/")(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })))
	return sm.LoadAndSave(h.RevokeStaleSessions(SessionSyncMiddleware(sm, svc, "/api/", "")(mux)))
}

func send(app http.Handler, method, path, body string, cookies []*http.Cookie) *http.Response {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	return w.Result()
}

func TestLocalLogin(t *testing.T) {
	const path = "/open-api/auth/login"
	store := &memAccountStore{users: map[string]*account.AppUser{
		"oidc-user": {ID: "1", OIDCSub: "oidc-user", Email: "a@luix.dev", Enabled: true, Roles: []string{account.DefaultAdminRole}},
	}}
	sm := session.NewMemoryManager(session.Config{})
	app := newLocalApp(t, LocalConfig{Password: "first", SecretKey: "k"}, sm, store)

	if res := send(app, "POST", path, `{"username":"admin","password":"nope"}`, nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: got %d", res.StatusCode)
	}
	if res := send(app, "POST", path, `not json`, nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("malformed body: got %d", res.StatusCode)
	}
	res := send(app, "POST", path, `{"username":" admin ","password":"first"}`, nil)
	cookies := res.Cookies()
	if res.StatusCode != http.StatusOK || len(cookies) == 0 {
		t.Fatalf("login failed: %d", res.StatusCode)
	}
	if res := send(app, "GET", "/api/me", "", cookies); res.StatusCode != http.StatusOK {
		t.Fatalf("signed-in admin rejected: %d", res.StatusCode)
	}

	// An administrator session left over from an OIDC setup must not work in local mode.
	oidc := send(app, "GET", "/oidc-session", "", nil).Cookies()
	if res := send(app, "GET", "/api/me", "", oidc); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("OIDC session accepted in local mode: %d", res.StatusCode)
	}

	// The same credentials survive a restart, a changed password does not.
	same := newLocalApp(t, LocalConfig{Password: "first", SecretKey: "k"}, sm, store)
	if res := send(same, "GET", "/api/me", "", cookies); res.StatusCode != http.StatusOK {
		t.Fatalf("session lost after restart: %d", res.StatusCode)
	}
	changed := newLocalApp(t, LocalConfig{Password: "second", SecretKey: "k"}, sm, store)
	res = send(changed, "POST", path, `{"username":"admin","password":"second"}`, cookies)
	if res.StatusCode != http.StatusOK || len(res.Cookies()) == 0 {
		t.Fatalf("sign-in with a stale cookie failed: %d", res.StatusCode)
	}
	if res := send(changed, "GET", "/api/me", "", res.Cookies()); res.StatusCode != http.StatusOK {
		t.Fatalf("new session rejected: %d", res.StatusCode)
	}
	if res := send(changed, "GET", "/api/me", "", cookies); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session survived a password change: %d", res.StatusCode)
	}
}

func TestLocalLoginIsRateLimited(t *testing.T) {
	app := newLocalApp(t, LocalConfig{Password: "p"}, session.NewMemoryManager(session.Config{}), &memAccountStore{users: map[string]*account.AppUser{}})
	for range maxLoginFailuresPerAddr {
		send(app, "POST", "/open-api/auth/login", `{"username":"admin","password":"x"}`, nil)
	}
	res := send(app, "POST", "/open-api/auth/login", `{"username":"admin","password":"p"}`, nil)
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Fatalf("not limited: %d", res.StatusCode)
	}
}

func TestLocalPasswordIsRequired(t *testing.T) {
	if _, err := NewLocalHandler(LocalConfig{Password: "  "}, nil, nil); !errors.Is(err, ErrLocalPasswordRequired) {
		t.Fatalf("got %v", err)
	}
}

func TestConfigHandler(t *testing.T) {
	for url, mode := range map[string]string{"": "local", "/login": "oidc"} {
		w := httptest.NewRecorder()
		ConfigHandler(url)(w, httptest.NewRequest("GET", "/", nil))
		var got struct {
			Mode         string  `json:"mode"`
			OIDCLoginURL *string `json:"oidcLoginUrl"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Mode != mode || (got.OIDCLoginURL != nil) != (url != "") {
			t.Errorf("%q: %+v %v", url, got, err)
		}
	}
}
