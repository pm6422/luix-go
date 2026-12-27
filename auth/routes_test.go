package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/session"
)

func bodyOf(t *testing.T, res *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(body))
}

func TestOIDCRoutes(t *testing.T) {
	p := newFakeProvider(t)
	p.claims = map[string]any{"sub": "u1", "email": "a@luix.dev", "email_verified": true, "name": "A", "picture": "x", "roles": []string{"app:admin"}}
	store := &memAccountStore{users: map[string]*account.AppUser{}}
	svc := account.NewService(store, account.Properties{Admit: account.AdmitRoles(map[string]string{"app:admin": account.DefaultAdminRole})})
	sm := session.NewMemoryManager(session.Config{})
	h, err := NewOIDCHandler(t.Context(), OIDCConfig{
		IssuerURI: p.URL, ClientID: "client", AppURL: "https://app.test", Scopes: []string{"openid", "roles"},
	}, sm, svc)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(sm.LoadAndSave, SessionSyncMiddleware(sm, svc, "", ""))
	h.RegisterRoutes(r)
	r.Group(func(r chi.Router) {
		r.Use(RequireAuth("", ""))
		account.NewHandler(svc, UserFromRequest).RegisterAuthenticatedRoutes(r)
	})

	want := `{"mode":"oidc","oidcLoginUrl":"/api/auth/login","oidcOrigin":"` + p.URL + `","rolesManaged":true}`
	if got := bodyOf(t, send(r, "GET", ConfigPath, "", nil)); got != want {
		t.Errorf("config: got %s, want %s", got, want)
	}
	if res := send(r, "GET", "/api/users/me", "", nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("guest: got %d", res.StatusCode)
	}

	login := send(r, "GET", LoginPath, "", nil)
	target, err := url.Parse(login.Header.Get("Location"))
	if err != nil || target.Query().Get("redirect_uri") != "https://app.test/api/auth/callback" {
		t.Fatalf("sign-in leads to %s (%v)", target, err)
	}
	callback := send(r, "GET", CallbackPath+"?code=c&state="+target.Query().Get("state"), "", login.Cookies())
	cookies := callback.Cookies()
	if res := send(r, "GET", "/api/users/me", "", cookies); res.StatusCode != http.StatusOK {
		t.Fatalf("signed in: got %d after %s", res.StatusCode, callback.Header.Get("Location"))
	}

	// A disabled user loses the session, but can go on to sign in at once.
	store.users["u1"].Enabled = false
	if res := send(r, "GET", LoginPath, "", cookies); res.StatusCode != http.StatusFound {
		t.Errorf("sign-in of a disabled user: got %d", res.StatusCode)
	}
	if res := send(r, "GET", LogoutPath, "", nil); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a link must not sign out: got %d", res.StatusCode)
	}
	if res := send(r, "POST", LogoutPath, "", nil); !strings.HasPrefix(res.Header.Get("Location"), p.URL+"/end?") {
		t.Errorf("signing out leads to %q", res.Header.Get("Location"))
	}
}

func TestRoutesWithoutProvider(t *testing.T) {
	sm := session.NewMemoryManager(session.Config{})
	local, err := NewLocalHandler(LocalConfig{Password: "p"}, sm, account.NewService(&memAccountStore{users: map[string]*account.AppUser{}}, account.Properties{}))
	if err != nil {
		t.Fatal(err)
	}
	for name, register := range map[string]func(chi.Router){"local": local.RegisterRoutes, "developer": RegisterDeveloperRoutes} {
		r := chi.NewRouter()
		r.Use(sm.LoadAndSave)
		register(r)
		if got := bodyOf(t, send(r, "GET", ConfigPath, "", nil)); got != `{"mode":"local","oidcLoginUrl":null,"oidcOrigin":null,"rolesManaged":false}` {
			t.Errorf("%s: config %s", name, got)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest("POST", LogoutPath, nil))
		if rec.Header().Get("Location") != "/" {
			t.Errorf("%s: signing out leads to %q", name, rec.Header().Get("Location"))
		}
	}
}
