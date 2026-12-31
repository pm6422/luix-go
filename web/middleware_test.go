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

func TestStrictHeaders(t *testing.T) {
	for _, tc := range []struct{ path, policy, inner, wantCache string }{
		{"/", StrictPolicy, "", "no-cache"},
		{"/assets/index-1a2b.js", StrictPolicy, "", ""},
		{"/assets", "default-src 'none'", "", "no-cache"},
		{"/api/users/me", StrictPolicy, "no-store", "no-store"}, // a later handler decides
	} {
		rec := httptest.NewRecorder()
		StrictHeaders(tc.policy)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.inner != "" {
				w.Header().Set("Cache-Control", tc.inner)
			}
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusNoContent {
			t.Errorf("%s: the handler was not called", tc.path)
		}
		for name, want := range map[string]string{
			"Content-Security-Policy": tc.policy, "Referrer-Policy": "same-origin", "Cache-Control": tc.wantCache,
			"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
		} {
			if got := rec.Header().Values(name); len(got) > 1 || rec.Header().Get(name) != want {
				t.Errorf("%s: %s = %q, want %q", tc.path, name, got, want)
			}
		}
	}
}
