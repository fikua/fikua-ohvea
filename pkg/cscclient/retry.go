package cscclient

import (
	"context"
	"errors"
	"time"
)

const (
	firstWait = 250 * time.Millisecond
	longWait  = 4 * time.Second
)

// unavailableError is a failure that can pass by itself: the DSS did not
// answer, or its proxy says that it is not there (502, 503, 504, or a 404 of the
// proxy itself).
type unavailableError struct{ error }

func (e *unavailableError) Unwrap() error { return e.error }

// retry runs the whole operation again while the DSS is not available, with
// longer and longer waits, until limit has passed or ctx ends. The limit does
// not cut an operation that is running: a slow signature is not a failure. The
// whole operation, because a SAD is for one signature. Any other failure, such
// as a refusal (4xx), returns at once.
func retry[T any](ctx context.Context, limit time.Duration, operation func(context.Context) (T, error)) (T, error) {
	deadline := time.Now().Add(limit)
	for wait := firstWait; ; wait = min(2*wait, longWait) {
		result, err := operation(ctx)
		var unavailable *unavailableError
		if err == nil || !errors.As(err, &unavailable) || time.Now().Add(wait).After(deadline) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, err // says more than "deadline exceeded"
		case <-time.After(wait):
		}
	}
}
