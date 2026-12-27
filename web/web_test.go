package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteErrorAndSPAHandler(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>SPA</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}

	h := SPAHandler(dir, []string{"/api/", "/open-api/"})

	// Client route -> index.html
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/jobs", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SPA") {
		t.Fatalf("expected SPA fallback, got %d %q", rec.Code, rec.Body.String())
	}

	// Static file -> served directly
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console.log") {
		t.Fatalf("expected asset, got %d %q", rec.Code, rec.Body.String())
	}

	// Missing asset -> 404
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing asset, got %d", rec.Code)
	}

	// Missing API route -> 404 ApiError JSON
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/unknown", nil))
	var apiErr ApiError
	if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil || apiErr.Error != "NOT_FOUND" {
		t.Fatalf("expected ApiError NOT_FOUND, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestWriteInternalError(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(previous)

	rec := httptest.NewRecorder()
	WriteInternalError(rec, httptest.NewRequest(http.MethodGet, "/api/items", nil), errors.New("column secret does not exist"))
	if body := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusInternalServerError ||
		body != `{"error":"INTERNAL_ERROR","message":"Internal server error"}` {
		t.Errorf("got %d %s", rec.Code, body)
	}
	if log := logged.String(); !strings.Contains(log, "column secret does not exist") || !strings.Contains(log, "/api/items") {
		t.Errorf("incomplete log entry: %s", log)
	}
}

func TestOrigin(t *testing.T) {
	for address, want := range map[string]string{
		"https://passport.example.com/oidc":  "https://passport.example.com",
		"http://localhost:3001/oidc/?a=b#c":  "http://localhost:3001",
		"https://user:pw@example.com:8443/x": "https://example.com:8443",
		"passport.example.com/oidc":          "",
		"/oidc":                              "",
		"https:///oidc":                      "",
		"://":                                "",
		"":                                   "",
	} {
		if got := Origin(address); got != want {
			t.Errorf("Origin(%q) = %q, want %q", address, got, want)
		}
	}
}
