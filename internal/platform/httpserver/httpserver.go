// Package httpserver runs the HTTP server of a service until its context ends.
package httpserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// Run serves handler, with telemetry, on addr. When ctx ends it waits up to
// 10 s for the open requests and returns nil.
func Run(ctx context.Context, addr string, handler http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: telemetry.HTTPHandler(handler), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
