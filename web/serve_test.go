package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"
)

// start runs s on a free port. stop ends its context; done receives what serve returned.
func start(t *testing.T, s Server) (url string, stop context.CancelFunc, done <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	result := make(chan error, 1)
	go func() { result <- s.serve(ctx, listener) }()
	return "http://" + listener.Addr().String(), stop, result
}

// receive waits for a value, but not forever.
func receive[T any](t *testing.T, from <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-from:
		return value
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

type answer struct {
	body string
	err  error
}

func get(url string) <-chan answer {
	result := make(chan answer, 1)
	go func() {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get(url)
		if err != nil {
			result <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		result <- answer{string(body), err}
	}()
	return result
}

func TestServeLetsOpenRequestsFinish(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	url, stop, done := start(t, Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-release
			if err := r.Context().Err(); err != nil {
				t.Errorf("the context of the request ended: %v", err)
			}
			_, _ = io.WriteString(w, "finished")
		}),
	})
	response := get(url)
	receive(t, entered, "the request")
	stop()
	select {
	case err := <-done:
		t.Fatalf("serve did not wait for the open request: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if got := receive(t, response, "the answer"); got.err != nil || got.body != "finished" {
		t.Errorf("answer = %q, %v", got.body, got.err)
	}
	if err := receive(t, done, "serve"); err != nil {
		t.Errorf("serve = %v", err)
	}
	if got := receive(t, get(url), "the refusal"); got.err == nil {
		t.Error("the server still answers after it has stopped")
	}
}

func TestServeCutsStreamsOff(t *testing.T) {
	for name, s := range map[string]Server{
		"after StreamGrace":   {StreamGrace: 20 * time.Millisecond, ShutdownGrace: time.Minute},
		"after ShutdownGrace": {ShutdownGrace: 20 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			entered, ended := make(chan struct{}), make(chan struct{})
			s.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(entered)
				<-r.Context().Done()
				close(ended)
			})
			url, stop, done := start(t, s)
			get(url)
			receive(t, entered, "the request")
			stop()
			receive(t, ended, "the end of the stream")
			if err := receive(t, done, "serve"); err != nil {
				t.Errorf("serve = %v", err)
			}
		})
	}
}

func TestServeCallsStartedAndBeforeStop(t *testing.T) {
	var url string
	var calls []string
	started, ready := make(chan struct{}), make(chan struct{})
	s := Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }),
		Started: func() {
			calls = append(calls, "started")
			close(started)
		},
		BeforeStop: func() {
			<-ready
			if got := receive(t, get(url), "an answer in BeforeStop"); got.body != "ok" {
				t.Errorf("answer in BeforeStop = %q, %v", got.body, got.err)
			}
			calls = append(calls, "before stop")
		},
	}
	url, stop, done := start(t, s)
	close(ready)
	receive(t, started, "Started")
	stop()
	if err := receive(t, done, "serve"); err != nil {
		t.Errorf("serve = %v", err)
	}
	if want := []string{"started", "before stop"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

type brokenListener struct{ net.Listener }

var errBroken = errors.New("broken")

func (brokenListener) Accept() (net.Conn, error) { return nil, errBroken }

func TestServeReportsFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	s := Server{Handler: http.NotFoundHandler(), BeforeStop: func() { stopped = true }}
	if err := s.serve(t.Context(), brokenListener{listener}); !errors.Is(err, errBroken) {
		t.Errorf("serve = %v, want %v", err, errBroken)
	}
	if !stopped {
		t.Error("BeforeStop was not called")
	}
}

func TestServeNeedsAFreePort(t *testing.T) {
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	err = Serve(t.Context(), Server{
		Port:    listener.Addr().(*net.TCPAddr).Port,
		Handler: http.NotFoundHandler(),
		Started: func() { t.Error("Started was called") },
	})
	if err == nil {
		t.Error("Serve used a port that is taken")
	}
}
