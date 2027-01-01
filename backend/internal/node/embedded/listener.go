package embedded

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// ServeConfig holds the two settings net/http applies itself. They are values, not timers of ours.
type ServeConfig struct {
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
}

func (c ServeConfig) withDefaults() ServeConfig {
	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = 10 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 60 * time.Second
	}
	return c
}

// Serve runs h on l until ctx ends, then shuts the server down gracefully and returns nil. It adds no route:
// with a nil handler every path is a 404. The one goroutine it starts only waits for ctx; it ends with Serve.
func Serve(ctx context.Context, l net.Listener, h http.Handler, cfg ServeConfig) error {
	cfg = cfg.withDefaults()
	if h == nil {
		h = http.NotFoundHandler()
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: cfg.ReadHeaderTimeout, IdleTimeout: cfg.IdleTimeout}
	stopped := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			srv.Shutdown(context.Background())
		case <-stopped:
		}
	}()
	err := srv.Serve(l)
	close(stopped)
	<-finished
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
