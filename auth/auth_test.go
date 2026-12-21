package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pm6422/luix-go/account"
	"github.com/pm6422/luix-go/session"
)

type memAccountStore struct {
	users map[string]*account.AppUser
}

func (m *memAccountStore) FindByID(ctx context.Context, id string) (*account.AppUser, error) {
	for _, u := range m.users {
		if u.ID == id {
			return u, nil
		}
	}
	return nil, nil
}
func (m *memAccountStore) FindBySubject(ctx context.Context, sub string) (*account.AppUser, error) {
	return m.users[sub], nil
}
func (m *memAccountStore) FindByEmailIgnoreCase(ctx context.Context, email string) (*account.AppUser, error) {
	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			return u, nil
		}
	}
	return nil, nil
}
func (m *memAccountStore) FindAllOrderByCreatedAtAsc(ctx context.Context) ([]*account.AppUser, error) {
	out := make([]*account.AppUser, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return out, nil
}
func (m *memAccountStore) Count(ctx context.Context) (int64, error) { return int64(len(m.users)), nil }
func (m *memAccountStore) CountEnabledByRole(ctx context.Context, role string) (int64, error) {
	var n int64
	for _, u := range m.users {
		if u.Enabled && u.HasRole(role) {
			n++
		}
	}
	return n, nil
}
func (m *memAccountStore) Save(ctx context.Context, u *account.AppUser) (*account.AppUser, error) {
	m.users[u.OIDCSub] = u
	return u, nil
}
func (m *memAccountStore) DeleteByID(ctx context.Context, id string) error {
	for k, u := range m.users {
		if u.ID == id {
			delete(m.users, k)
		}
	}
	return nil
}

func TestSessionSyncAndRoleMiddleware(t *testing.T) {
	store := &memAccountStore{
		users: map[string]*account.AppUser{
			"sub-1": {ID: "1", OIDCSub: "sub-1", Email: "a@luix.dev", Enabled: true, Roles: []string{"ROLE_VIEWER"}},
		},
	}
	acctSvc := account.NewService(store, account.Properties{})
	sm := session.NewMemoryManager(session.Config{CookieName: "TEST_SID"})

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), SessionKeySubject, "sub-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/api/admin", RequireRole("ROLE_ADMIN", "/api/", "/")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	mux.Handle("/api/data", RequireAuth("/api/", "/")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	handler := sm.LoadAndSave(SessionSyncMiddleware(sm, acctSvc, "/api/", "/?error=account_disabled")(mux))

	// Unauthenticated API -> 401
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/data", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// Sign in
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login", nil))
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	// Viewer accesses /api/data -> 200
	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer, got %d", rec.Code)
	}

	// Viewer accesses /api/admin -> 403
	req = httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on admin route, got %d", rec.Code)
	}

	// Promote live in DB -> next request immediately gets 200 without re-login!
	store.users["sub-1"].Roles = []string{"ROLE_ADMIN"}
	req = httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after live promotion, got %d", rec.Code)
	}

	// Disable live in DB -> next request immediately gets 401 account_disabled!
	store.users["sub-1"].Enabled = false
	req = httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after disable, got %d", rec.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "account_disabled" {
		t.Fatalf("expected account_disabled error, got %v", body)
	}
}
