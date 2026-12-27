package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		body   string
	}{
		{Invalid("%s is required", "Name"), 400, `{"error":"INVALID_ARGUMENT","message":"Name is required"}`},
		{fmt.Errorf("wrapped: %w", NotFound("Job not found")), 404, `{"error":"NOT_FOUND","message":"Job not found"}`},
		{Conflict("In use"), 409, `{"error":"DATA_CONFLICT","message":"In use"}`},
		{Fail(http.StatusForbidden, "No"), 403, `{"error":"ACCESS_DENIED","message":"No"}`},
		{Fail(http.StatusBadGateway, "Down"), 502, `{"error":"BAD_GATEWAY","message":"Down"}`},
		{&Error{Status: 409, Code: "IN_USE", Message: "Busy"}, 409, `{"error":"IN_USE","message":"Busy"}`},
		{errors.New("password=secret"), 500, `{"error":"INTERNAL_ERROR","message":"Internal server error"}`},
	} {
		rec := httptest.NewRecorder()
		WriteFailure(rec, httptest.NewRequest(http.MethodGet, "/", nil), tc.err)
		if got := strings.TrimSpace(rec.Body.String()); rec.Code != tc.status || got != tc.body {
			t.Errorf("%v: %d %s", tc.err, rec.Code, got)
		}
	}
}

func TestReadJSON(t *testing.T) {
	for body, want := range map[string]string{
		`{"count":2}`:   "",
		`{"count":"x"}`: "count has the wrong type",
		`[]`:            "The request body is not valid JSON",
		`{`:             "The request body is not valid JSON",
		``:              "The request body is not valid JSON",
	} {
		dst := struct {
			Count int `json:"count"`
		}{Count: 1}
		got := ""
		if err := ReadJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), &dst); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%q: got %q", body, got)
		}
		if body == "" {
			if err := ReadOptionalJSON(httptest.NewRequest(http.MethodPost, "/", nil), &dst); err != nil || dst.Count != 1 {
				t.Errorf("optional: %+v, %v", dst, err)
			}
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Referrer-Policy", "same-origin")
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	h := rec.Header()
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Security-Policy") != "frame-ancestors 'none'" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("unexpected headers: %v", h)
	}
}
