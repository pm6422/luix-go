package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"
)

const defaultShutdownGrace = 5 * time.Second

// Server describes what Serve runs. Only Port and Handler are required.
type Server struct {
	Port    int
	Handler http.Handler

	// Started is called once the server can be reached.
	Started func()
	// BeforeStop is called before the server stops, while it still answers requests. It is also
	// called when serving failed.
	BeforeStop func()

	// ReadTimeout and WriteTimeout limit a whole request and its answer. Zero means no limit, which
	// streams and large downloads need.
	ReadTimeout  time.Duration
	WriteTimeout time.Duration

	// ShutdownGrace is how long open requests may take to finish. The default is 5 seconds; Docker
	// kills a container 10 seconds after asking it to stop.
	ShutdownGrace time.Duration
	// StreamGrace ends the context of open requests earlier, for streams that would never finish on
	// their own. Without it, the context ends after ShutdownGrace.
	StreamGrace time.Duration
}

// Serve answers requests until ctx ends, then waits for the open ones. Requests that take longer
// than ShutdownGrace are cut off, which is not an error.
func Serve(ctx context.Context, s Server) error {
	listener, err := net.Listen("tcp", ":"+strconv.Itoa(s.Port))
	if err != nil {
		return err
	}
	return s.serve(ctx, listener)
}

func (s Server) serve(ctx context.Context, listener net.Listener) error {
	// Requests outlive ctx, so that they can finish.
	requests, cutOff := context.WithCancel(context.WithoutCancel(ctx))
	defer cutOff()
	server := &http.Server{
		Handler:           s.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       s.ReadTimeout,
		WriteTimeout:      s.WriteTimeout,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return requests },
	}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	if s.Started != nil {
		s.Started()
	}

	var serveErr error
	select {
	case err := <-failed:
		serveErr = fmt.Errorf("serve HTTP: %w", err)
	case <-ctx.Done():
	}
	slog.Info("Stopping the server...")
	if s.BeforeStop != nil {
		s.BeforeStop()
	}

	if s.StreamGrace > 0 {
		timer := time.AfterFunc(s.StreamGrace, cutOff)
		defer timer.Stop()
	}
	grace := s.ShutdownGrace
	if grace <= 0 {
		grace = defaultShutdownGrace
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	err := server.Shutdown(shutdown)
	if errors.Is(err, context.DeadlineExceeded) {
		cutOff()
		err = server.Close()
	}
	return errors.Join(serveErr, err)
}
