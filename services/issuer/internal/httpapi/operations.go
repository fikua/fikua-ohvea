package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// The business operations of the issuer (OBS-09), a closed list.
const (
	opOfferCreate            = "offer.create"            // the portal triggers an issuance
	opIdentificationComplete = "identification.complete" // a person submits the identification form
	opIdentificationReject   = "identification.reject"   // a person denies access
	opTokenIssue             = "token.issue"             // the authorization server issues an access token
	opCredentialIssue        = "credential.issue"        // the wallet receives a credential
	opCredentialRevoke       = "credential.revoke"       // the portal revokes a credential
)

// operations is ohvea.business.operations for the issuer. The global meter
// provider binds it once telemetry.Setup has run.
var operations = telemetry.NewOperations()

// count records one operation from its error: success when err is nil;
// rejected, with the OAuth 2.0 error code as error.type, when the client's
// request was refused (4xx); error otherwise. A failure of the service is
// logged as ERROR with the trace; a refusal only as INFO, without the
// message, which can echo the request (OBS-05, OBS-08).
func count(ctx context.Context, operation string, err error) {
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
