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

// countErr records one operation from its error (telemetry.Record): a
// refusal carries the OAuth 2.0 error code; a failure that is not an OAuth
// error is server_error.
func countErr(ctx context.Context, operation string, err error) {
	operations.Record(ctx, operation, err, oauthClass)
}

// oauthClass classifies an error by its OAuth 2.0 exception: a 4xx is the
// client's, anything else the service's.
func oauthClass(err error) (string, bool) {
	var exc *oauth2.Exception
	if !errors.As(err, &exc) {
		return "server_error", false
	}
	return exc.Err.Code, exc.HTTPStatus < http.StatusInternalServerError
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
