package web

import (
	"net/http"
	"strings"
)

// NoStoreMiddleware marks responses as uncacheable.
func NoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders keeps pages out of the frames of other sites, which could trick the user into
// clicking there, and stops browsers from guessing content types. A later handler may set
// stricter values.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

// StrictPolicy allows a page to load content only from the application itself, except pictures.
const StrictPolicy = "default-src 'self'; " +
	"img-src 'self' data: https:; " + // https: for account pictures
	"style-src 'self' 'unsafe-inline'; " +
	"object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

// StrictHeaders is used instead of SecurityHeaders by applications that show content they do not
// control, or secrets. The policy, such as StrictPolicy, limits what a page can load. Browsers ask
// for everything outside /assets/ again, so that a new policy takes effect at once.
func StrictHeaders(policy string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", policy)
			h.Set("Referrer-Policy", "same-origin")
			// File names under /assets/ change with their content; everything else must be checked.
			if !strings.HasPrefix(r.URL.Path, "/assets/") {
				h.Set("Cache-Control", "no-cache")
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// AdaptiveSecureCookieMiddleware adds the Secure attribute to the named cookie on HTTPS requests only,
// so one deployment can serve both HTTPS and plain-HTTP LAN access. Register it before the session
// middleware. It trusts forwarded protocol headers; a forged one only affects the sender's own cookie.
func AdaptiveSecureCookieMiddleware(cookieName string) func(http.Handler) http.Handler {
	prefix := cookieName + "="
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !IsHTTPSRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			sw := &secureCookieResponseWriter{ResponseWriter: w, prefix: prefix}
			next.ServeHTTP(sw, r)
			sw.apply()
		})
	}
}

type secureCookieResponseWriter struct {
	http.ResponseWriter
	prefix  string
	applied bool
}

func (sw *secureCookieResponseWriter) WriteHeader(code int) {
	sw.apply()
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *secureCookieResponseWriter) Write(b []byte) (int, error) {
	sw.apply()
	return sw.ResponseWriter.Write(b)
}

// FlushError covers handlers that flush headers before writing, such as SSE streams.
func (sw *secureCookieResponseWriter) FlushError() error {
	sw.apply()
	return http.NewResponseController(sw.ResponseWriter).Flush()
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (sw *secureCookieResponseWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

func (sw *secureCookieResponseWriter) apply() {
	if sw.applied {
		return
	}
	sw.applied = true
	cookies := sw.Header()["Set-Cookie"]
	for i, c := range cookies {
		if strings.HasPrefix(c, sw.prefix) && !strings.Contains(strings.ToLower(c), "; secure") {
			cookies[i] = c + "; Secure"
		}
	}
}

// IsHTTPSRequest reports whether the client connected over HTTPS, directly or through a proxy that
// sets X-Forwarded-Proto, X-Forwarded-Ssl or Forwarded.
func IsHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if strings.EqualFold(strings.TrimSpace(first), "https") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") {
		return true
	}
	for _, part := range strings.FieldsFunc(strings.ToLower(r.Header.Get("Forwarded")), func(c rune) bool {
		return c == ';' || c == ','
	}) {
		if name, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok && name == "proto" && strings.Trim(value, `"`) == "https" {
			return true
		}
	}
	return false
}
