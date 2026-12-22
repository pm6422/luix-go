package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdaptiveSecureCookie(t *testing.T) {
	handlers := map[string]http.HandlerFunc{
		"implicit": func(w http.ResponseWriter, r *http.Request) {},
		"write":    func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("x")) },
		"header":   func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusFound) },
		"flush":    func(w http.ResponseWriter, r *http.Request) { _ = http.NewResponseController(w).Flush() },
	}
	for name, inner := range handlers {
		for _, proto := range []string{"http", "https"} {
			h := AdaptiveSecureCookieMiddleware("SID")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "1"})
				http.SetCookie(w, &http.Cookie{Name: "SID2", Value: "secure"})
				inner(w, r)
			}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Forwarded-Proto", proto)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			got := rec.Result().Cookies()
			if len(got) != 2 || got[0].Secure != (proto == "https") || got[1].Secure {
				t.Errorf("%s over %s: %+v", name, proto, got)
			}
		}
	}
}

func TestIsHTTPSRequest(t *testing.T) {
	for _, tc := range []struct {
		header, value string
		want          bool
	}{
		{"X-Forwarded-Proto", "https, http", true},
		{"X-Forwarded-Proto", "http, https", false},
		{"X-Forwarded-Ssl", "on", true},
		{"Forwarded", "for=1.2.3.4;proto=https", true},
		{"Forwarded", `for=1.2.3.4, for=5.6.7.8; Proto="https"`, true},
		{"Forwarded", "for=1.2.3.4;proto=http", false},
		{"X-Other", "https", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set(tc.header, tc.value)
		if got := IsHTTPSRequest(req); got != tc.want {
			t.Errorf("%s: %s = %v, want %v", tc.header, tc.value, got, tc.want)
		}
	}
}

func TestNoStoreMiddleware(t *testing.T) {
	rec := httptest.NewRecorder()
	NoStoreMiddleware(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected headers: %v", rec.Header())
	}
}
