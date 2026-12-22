package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2/memstore"
)

func TestNewManagerUsesGivenStoreAndConfig(t *testing.T) {
	store := memstore.NewWithCleanupInterval(0)
	sm := NewManager(store, Config{CookieName: "SID", Lifetime: time.Hour, Secure: true})

	rec := httptest.NewRecorder()
	sm.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), "k", "v")
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "SID" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}
	if saved, _ := store.All(); len(saved) != 1 {
		t.Fatalf("expected the session in the given store, got %d", len(saved))
	}
	if sm.IdleTimeout != time.Hour {
		t.Fatalf("idle timeout should default to the lifetime, got %v", sm.IdleTimeout)
	}
}

func TestNewMemoryManagerDefaults(t *testing.T) {
	sm := NewMemoryManager(Config{})
	if sm.Store == nil || sm.Cookie.Name != DefaultCookieName || sm.Lifetime != DefaultLifetime {
		t.Fatalf("unexpected defaults: %+v", sm)
	}
}
