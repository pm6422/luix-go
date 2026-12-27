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

func TestCurrentUserOfGuest(t *testing.T) {
	r := chi.NewRouter()
	NewHandler(nil, func(*http.Request) *AppUser { return nil }).RegisterPublicRoutes(r)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/open-api/accounts/user", nil))
	if body := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || body != `{"isAuthenticated":false}` {
		t.Errorf("got %d %s", rec.Code, body)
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
