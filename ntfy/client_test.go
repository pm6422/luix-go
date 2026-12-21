package ntfy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPublishToSuccess(t *testing.T) {
	var gotAuth string
	var gotContentType string
	var gotMsg Message

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotMsg); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer srv.Close()

	client := NewClient("", "")
	err := client.PublishTo(context.Background(), srv.URL+"/", "tk_abc", Message{
		Topic:    "alerts",
		Title:    "中文标题 🚀",
		Message:  "body",
		Priority: 4,
		Tags:     []string{"rotating_light"},
		Actions:  []Action{ViewAction("View Log", "https://example.com/logs/1")},
	})
	if err != nil {
		t.Fatalf("PublishTo: %v", err)
	}
	if gotAuth != "Bearer tk_abc" {
		t.Fatalf("Authorization = %q, want Bearer tk_abc", gotAuth)
	}
	if gotContentType != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if gotMsg.Topic != "alerts" || gotMsg.Title != "中文标题 🚀" || len(gotMsg.Actions) != 1 {
		t.Fatalf("unexpected payload: %+v", gotMsg)
	}
}

func TestPublishToHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "")
	err := client.Publish(context.Background(), Message{Topic: "t", Message: "m"})
	var nErr *Error
	if !errors.As(err, &nErr) || nErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected ntfy HTTP 403 error, got %v", err)
	}
}

func TestDeriveIconURL(t *testing.T) {
	if got := DeriveIconURL("https://sched.example.com:8443/logs?open=1", "/images/logo.png"); got != "https://sched.example.com:8443/images/logo.png" {
		t.Fatalf("got %q", got)
	}
	for _, local := range []string{"", "http://localhost:3005/a", "http://127.0.0.1:3005/a", "http://[::1]:3005/a"} {
		if got := DeriveIconURL(local, "/images/logo.png"); got != "" {
			t.Fatalf("DeriveIconURL(%q) = %q, want empty", local, got)
		}
	}
}
