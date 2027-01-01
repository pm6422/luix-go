package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/session"
)

// fakeProvider is a minimal OIDC provider that signs ES384 tokens, as Passport does.
type fakeProvider struct {
	*httptest.Server
	down        atomic.Bool
	discoveries atomic.Int32
	claims      map[string]any
	userInfo    map[string]any
	sign        func(claims map[string]any) string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.discoveries.Add(1)
		if p.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "userinfo_endpoint": p.URL + "/me", "end_session_endpoint": p.URL + "/end",
			"id_token_signing_alg_values_supported": []string{"ES384"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "ES384", Use: "sig"}}})
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		if p.userInfo == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, p.userInfo)
	})
	p.sign = func(extra map[string]any) string {
		claims := map[string]any{"iss": p.URL, "aud": "client", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
		for k, v := range extra {
			claims[k] = v
		}
		payload, _ := json.Marshal(claims)
		sig, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return ""
		}
		token, _ := sig.CompactSerialize()
		return token
	}
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": p.sign(p.claims)})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

type testApp struct {
	http.Handler
	oidc  *OIDCHandler
	store *memAccountStore
}

func newTestApp(t *testing.T, p *fakeProvider, props account.Properties) *testApp {
	t.Helper()
	store := &memAccountStore{users: map[string]*account.AppUser{}}
	svc := account.NewService(store, props)
	sm := session.NewMemoryManager(session.Config{CookieName: "SID"})
	h, err := NewOIDCHandler(context.Background(), OIDCConfig{
		IssuerURI: p.URL, ClientID: "client", ClientSecret: "secret", AppURL: "https://app.test", LazyDiscovery: true,
	}, sm, svc)
	if err != nil {
		t.Fatal(err)
	}
	return &testApp{Handler: newTestMux(sm, svc, h), oidc: h, store: store}
}

func newTestMux(sm *scs.SessionManager, svc *account.Service, h *OIDCHandler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", h.HandleLogin)
	mux.HandleFunc("/callback", h.HandleCallback)
	mux.HandleFunc("/logout", h.HandleLogout)
	mux.HandleFunc("POST /backchannel", h.HandleBackchannelLogout)
	mux.Handle("/api/data", RequireRole(account.DefaultAdminRole, "/api/", "/")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	return sm.LoadAndSave(SessionSyncMiddleware(sm, svc, "", "")(mux))
}

func (a *testApp) get(path string, cookies ...*http.Cookie) *http.Response {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec.Result()
}

// signIn runs login and callback, returning the callback response.
func (a *testApp) signIn(t *testing.T) *http.Response {
	t.Helper()
	login := a.get("/login")
	target, err := url.Parse(login.Header.Get("Location"))
	if err != nil || target.Query().Get("state") == "" {
		t.Fatalf("unexpected login redirect %q (%v)", login.Header.Get("Location"), err)
	}
	return a.get("/callback?code=c&state="+url.QueryEscape(target.Query().Get("state")), login.Cookies()...)
}

func TestLazyDiscoveryRecovers(t *testing.T) {
	p := newFakeProvider(t)
	p.down.Store(true)
	app := newTestApp(t, p, account.Properties{})
	if n := p.discoveries.Load(); n != 0 {
		t.Fatalf("construction must not contact the provider, got %d requests", n)
	}

	// A burst during an outage makes a single request.
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if loc := app.get("/login").Header.Get("Location"); loc != "https://app.test/?error=provider_unavailable" {
				t.Errorf("unexpected redirect %q", loc)
			}
		})
	}
	wg.Wait()
	if n := p.discoveries.Load(); n != 1 {
		t.Fatalf("expected 1 discovery request, got %d", n)
	}
	if loc := app.get("/logout").Header.Get("Location"); loc != "https://app.test/" {
		t.Fatalf("logout must work during an outage, got %q", loc)
	}

	p.down.Store(false)
	app.oidc.mu.Lock()
	app.oidc.lastFailureAt = time.Now().Add(-discoveryCooldown)
	app.oidc.mu.Unlock()

	// A caller that has gone away must not fail the shared attempt.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := app.oidc.Discover(cancelled); err != nil {
		t.Fatal(err)
	}
	if loc := app.get("/login").Header.Get("Location"); !strings.HasPrefix(loc, p.URL+"/auth?") {
		t.Fatalf("unexpected redirect %q", loc)
	}
	if loc := app.get("/logout").Header.Get("Location"); !strings.HasPrefix(loc, p.URL+"/end?") {
		t.Fatalf("unexpected logout redirect %q", loc)
	}
	if n := p.discoveries.Load(); n != 2 {
		t.Fatalf("metadata should be fetched once after recovery, got %d requests", n)
	}
}

func TestDiscoverInBackground(t *testing.T) {
	p := newFakeProvider(t)
	app := newTestApp(t, p, account.Properties{})
	app.oidc.DiscoverInBackground(t.Context())
	for deadline := time.Now().Add(5 * time.Second); p.discoveries.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the metadata was not fetched")
		}
	}
	app.get("/login")
	if n := p.discoveries.Load(); n != 1 {
		t.Fatalf("the sign-in must use the fetched metadata, got %d requests", n)
	}
}

func TestEagerDiscoveryStillFailsAtStartup(t *testing.T) {
	p := newFakeProvider(t)
	p.down.Store(true)
	_, err := NewOIDCHandler(context.Background(), OIDCConfig{IssuerURI: p.URL, ClientID: "client", AppURL: "https://app.test"}, nil, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestSignInWithAdmissionPolicy(t *testing.T) {
	allowed := true
	policy := func(c account.OIDCClaims) account.Admission {
		if !allowed {
			return account.Admission{}
		}
		return account.AdmitEmails([]string{"boss@example.com"}, account.DefaultAdminRole)(c)
	}

	for name, tc := range map[string]struct {
		email    string
		verified any
		want     string
	}{
		"listed":              {"Boss@example.com", true, "https://app.test/"},
		"verified as string":  {"boss@example.com", "true", "https://app.test/"},
		"no verified claim":   {"boss@example.com", nil, "https://app.test/?error=access_denied"},
		"unverified":          {"boss@example.com", false, "https://app.test/?error=access_denied"},
		"unverified (string)": {"boss@example.com", "false", "https://app.test/?error=access_denied"},
		"not listed":          {"other@example.com", true, "https://app.test/?error=access_denied"},
	} {
		t.Run(name, func(t *testing.T) {
			allowed = true
			p := newFakeProvider(t)
			p.claims = map[string]any{"sub": "s", "name": "N", "picture": "p", "email": tc.email, "email_verified": tc.verified}
			app := newTestApp(t, p, account.Properties{Admit: policy})

			resp := app.signIn(t)
			if loc := resp.Header.Get("Location"); loc != tc.want {
				t.Fatalf("redirected to %q, want %q", loc, tc.want)
			}
			if strings.Contains(tc.want, "error") {
				if len(app.store.users) != 0 {
					t.Fatal("rejected user was stored")
				}
				return
			}
			if got := app.get("/api/data", resp.Cookies()...); got.StatusCode != http.StatusOK {
				t.Fatalf("expected access after sign-in, got %d", got.StatusCode)
			}
			allowed = false
			if got := app.get("/api/data", resp.Cookies()...); got.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected the session to be revoked, got %d", got.StatusCode)
			}
		})
	}
}

func TestEmailVerifiedFromUserInfo(t *testing.T) {
	for name, tc := range map[string]struct {
		email string
		want  string
	}{
		"same email":  {"boss@example.com", "https://app.test/"},
		"other email": {"other@example.com", "https://app.test/?error=access_denied"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newFakeProvider(t)
			p.claims = map[string]any{"sub": "s", "name": "N", "picture": "p", "email": "boss@example.com"}
			p.userInfo = map[string]any{"sub": "s", "email": tc.email, "email_verified": true}
			app := newTestApp(t, p, account.Properties{Admit: account.AdmitEmails([]string{"boss@example.com"})})
			if loc := app.signIn(t).Header.Get("Location"); loc != tc.want {
				t.Fatalf("redirected to %q, want %q", loc, tc.want)
			}
		})
	}
}

func TestSignInWithProviderRoles(t *testing.T) {
	for name, tc := range map[string]struct {
		idToken, userInfo any
		scopes            []string
		allowed           bool
	}{
		"id token":              {idToken: []string{"other", "app:admin"}, scopes: []string{"openid", "roles"}, allowed: true},
		"single string":         {idToken: "app:admin", scopes: []string{"openid", "roles"}, allowed: true},
		"user info":             {userInfo: []string{"app:admin"}, scopes: []string{"openid", "roles"}, allowed: true},
		"id token has priority": {idToken: []string{}, userInfo: []string{"app:admin"}, scopes: []string{"openid", "roles"}},
		"other role":            {idToken: []string{"other"}, scopes: []string{"openid", "roles"}},
		"no roles":              {scopes: []string{"openid", "roles"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newFakeProvider(t)
			// Complete otherwise, so only missing roles lead to a UserInfo request.
			p.claims = map[string]any{"sub": "s1", "email": "a@example.com", "email_verified": true, "name": "A", "picture": "https://x/a.png"}
			p.userInfo = map[string]any{"sub": "s1"}
			if tc.idToken != nil {
				p.claims["roles"] = tc.idToken
			}
			if tc.userInfo != nil {
				p.userInfo["roles"] = tc.userInfo
			}
			app := newTestApp(t, p, account.Properties{Admit: account.AdmitRoles(map[string]string{"app:admin": account.DefaultAdminRole})})
			app.oidc.cfg.Scopes = tc.scopes

			resp := app.signIn(t)
			if denied := strings.Contains(resp.Header.Get("Location"), "error=access_denied"); denied == tc.allowed {
				t.Fatalf("allowed = %v, redirected to %s", !denied, resp.Header.Get("Location"))
			}
			want := http.StatusUnauthorized
			if tc.allowed {
				want = http.StatusOK
			}
			if got := app.get("/api/data", resp.Cookies()...).StatusCode; got != want {
				t.Fatalf("got status %d, want %d", got, want)
			}
		})
	}
}

func TestCallbackErrors(t *testing.T) {
	app := newTestApp(t, newFakeProvider(t), account.Properties{})
	for code, want := range map[string]string{
		"login_required": "https://app.test/",
		"access_denied":  "https://app.test/?error=",
	} {
		resp := app.get("/callback?state=s&error=" + code)
		got := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound || (code == "login_required" && got != want) || !strings.HasPrefix(got, want) {
			t.Errorf("%s: status %d, Location %q, want %q", code, resp.StatusCode, got, want)
		}
	}
}

func TestLoginForwardsPromptLanguageAndTheme(t *testing.T) {
	app := newTestApp(t, newFakeProvider(t), account.Properties{})
	for query, want := range map[string]map[string]string{
		"?prompt=login&lang=zh-CN&theme=dark": {"prompt": "login", "ui_locales": "zh-CN", "theme": "dark"},
		"?lang=en&theme=system":               {"prompt": "", "ui_locales": "en", "theme": "system"},
		"?lang=a%20b&theme=pink":              {"ui_locales": "", "theme": ""},
		"":                                    {"prompt": "", "ui_locales": "", "theme": ""},
	} {
		target, err := url.Parse(app.get("/login" + query).Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range want {
			if got := target.Query().Get(name); got != value {
				t.Errorf("%q: %s is %q, want %q", query, name, got, value)
			}
		}
	}
}
