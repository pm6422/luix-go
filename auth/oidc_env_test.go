package auth

import (
	"reflect"
	"strings"
	"testing"

	"github.com/alexedwards/scs/v2/memstore"
	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/env"
	"github.com/pm6422/luix-go/session"
)

func envOf(vars map[string]string) *env.Env {
	return env.New(func(key string) (string, bool) {
		value, ok := vars[key]
		return value, ok
	})
}

func TestOIDCFromEnv(t *testing.T) {
	e := envOf(map[string]string{
		"OIDC_ISSUER_URI": " https://id.example.com/oidc/ ", "OIDC_CLIENT_ID": "client", "OIDC_CLIENT_SECRET": "secret",
	})
	got := OIDCFromEnv(e, "https://app.example.com", RolesScope)
	want := OIDCConfig{
		IssuerURI: "https://id.example.com/oidc/", ClientID: "client", ClientSecret: "secret",
		AppURL: "https://app.example.com", Scopes: []string{"openid", "profile", "email", "roles"}, LazyDiscovery: true,
	}
	if err := e.Err(); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
}

func TestOIDCFromEnvScopes(t *testing.T) {
	for name, test := range map[string]struct {
		scopes string
		needed []string
		want   string
	}{
		"nothing needed":     {"", nil, "openid profile email"},
		"needed one missing": {"openid email", []string{RolesScope}, "openid email roles"},
		"needed one given":   {"roles  openid", []string{RolesScope}, "roles openid"},
		"more than needed":   {"openid roles", nil, "openid roles"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := OIDCFromEnv(envOf(map[string]string{"OIDC_SCOPES": test.scopes}), "https://app.example.com", test.needed...)
			if got := strings.Join(cfg.Scopes, " "); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestOIDCFromEnvReportsAllMissingVariables(t *testing.T) {
	e := envOf(map[string]string{"OIDC_CLIENT_SECRET": "  "})
	OIDCFromEnv(e, "https://app.example.com")
	err := e.Err()
	if err == nil {
		t.Fatal("no error without any variable")
	}
	for _, key := range []string{"OIDC_ISSUER_URI", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"} {
		if !strings.Contains(err.Error(), key+" is required") {
			t.Errorf("%s is not reported: %v", key, err)
		}
	}
}

func TestOIDCFromEnvStartsWithoutProvider(t *testing.T) {
	provider := newFakeProvider(t)
	provider.down.Store(true)
	e := envOf(map[string]string{
		"OIDC_ISSUER_URI": provider.URL, "OIDC_CLIENT_ID": "client", "OIDC_CLIENT_SECRET": "secret",
	})
	sessions := session.NewManager(memstore.New(), session.Config{CookieName: "test"})
	h, err := NewOIDCHandler(t.Context(), OIDCFromEnv(e, "https://app.example.com"), sessions, account.NewService(nil, account.Properties{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Discover(t.Context()); err == nil {
		t.Fatal("the provider is down, but discovery succeeded")
	}
}
