package account

import (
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
