package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// The business operations of the verifier (OBS-09), a closed list.
const (
	opSessionCreate      = "presentation.request" // a relying party asks for a presentation
	opPresentationVerify = "presentation.verify"  // a wallet answers and the verifier checks it
)

// operations is ohvea.business.operations for the relying party.
var operations = telemetry.NewOperations()

// countErr records an operation from an error, as the issuer does: success,
// rejected with the OAuth 2.0 code (4xx), or error.
func countErr(ctx context.Context, operation string, err error) {
	if err == nil {
		operations.Count(ctx, operation, telemetry.OutcomeSuccess, "")
		return
	}
	var exc *oauth2.Exception
	if errors.As(err, &exc) && exc.HTTPStatus < http.StatusInternalServerError {
		operations.Count(ctx, operation, telemetry.OutcomeRejected, exc.Err.Code)
		slog.InfoContext(ctx, operation+" rejected", "error.type", exc.Err.Code)
		return
	}
	errorType := "server_error"
	if exc != nil {
		errorType = exc.Err.Code
	}
	operations.Count(ctx, operation, telemetry.OutcomeError, errorType)
	slog.ErrorContext(ctx, operation+" failed", telemetry.ErrorAttrs(errorType, err)...)
}

// countResult records a verification that ran: success, or rejected with
// the result's error code (the presentation did not pass the checks).
func countResult(ctx context.Context, result verifier.Result) {
	if result.Status == verifier.StatusSuccess {
		operations.Count(ctx, opPresentationVerify, telemetry.OutcomeSuccess, "")
		return
	}
	operations.Count(ctx, opPresentationVerify, telemetry.OutcomeRejected, result.Error)
	slog.InfoContext(ctx, opPresentationVerify+" rejected", "error.type", result.Error)
}
