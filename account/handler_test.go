package account

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

type oneUserStore struct {
	Store
	user *AppUser
}

func (s oneUserStore) FindBySubject(context.Context, string) (*AppUser, error) { return s.user, nil }
func (s oneUserStore) Save(_ context.Context, user *AppUser) (*AppUser, error) { return user, nil }

func TestCurrentUser(t *testing.T) {
	zone := "Europe/Budapest"
	user := &AppUser{ID: "1", OIDCSub: "s", Email: "a@luix.dev", Enabled: true, Roles: []string{"ROLE_USER"}, TimeZoneID: &zone, TimeFormatID: "12H"}
	var current *AppUser
	h := NewHandler(NewService(oneUserStore{user: user}, Properties{}), func(*http.Request) *AppUser { return current })
	r := chi.NewRouter()
	h.RegisterAuthenticatedRoutes(r)
	h.RegisterAdminRoutes(r)
	call := func(method, body string, wantStatus int, want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(method, "/api/users/me", strings.NewReader(body)))
		if rec.Code != wantStatus || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s %s: got %d %s", method, body, rec.Code, rec.Body)
		}
	}

	call("GET", "", http.StatusUnauthorized, `"UNAUTHORIZED"`)
	call("PATCH", "{}", http.StatusUnauthorized, `"UNAUTHORIZED"`)
	current = user
	call("GET", "", http.StatusOK, `"isAdmin":false`)
	// What is left out stays, and null clears the time zone.
	call("PATCH", `{"timeFormatId":"24H"}`, http.StatusOK, `{"timeZoneId":"Europe/Budapest","timeFormatId":"24H"}`)
	call("PATCH", `{"timeZoneId":null}`, http.StatusOK, `{"timeZoneId":null,"timeFormatId":"24H"}`)
	call("PATCH", `{"timeZoneId":"Mars/Base"}`, http.StatusBadRequest, `"INVALID_ARGUMENT"`)
}

func TestListTimeZones(t *testing.T) {
	r := chi.NewRouter()
	NewHandler(nil, nil).RegisterAuthenticatedRoutes(r)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/time-zones", nil))
	want := `{"id":"Asia/Shanghai","label":"Asia/Shanghai (+08:00)","offset":"+08:00"}`
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
		t.Errorf("got %d without %s", rec.Code, want)
	}
}

type brokenStore struct{ Store }

func (brokenStore) FindAllOrderByCreatedAtAsc(context.Context) ([]*AppUser, error) {
	return nil, errors.New("relation app_user does not exist")
}

func TestUnexpectedErrorIsNotShown(t *testing.T) {
	r := chi.NewRouter()
	NewHandler(NewService(brokenStore{}, Properties{}), func(*http.Request) *AppUser { return nil }).RegisterAdminRoutes(r)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/users", nil))
	if body := rec.Body.String(); rec.Code != http.StatusInternalServerError || strings.Contains(body, "app_user") {
		t.Errorf("got %d %s", rec.Code, body)
	}
}
