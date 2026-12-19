package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// The business operations of the issuer (OBS-09), a closed list.
const (
	opOfferCreate            = "offer.create"            // the portal triggers an issuance
	opIdentificationComplete = "identification.complete" // a person submits the identification form
	opOfferAccept            = "offer.accept"            // a person accepts a credential offer
	opOfferReject            = "offer.reject"            // a person rejects a credential offer
	opIdentificationReject   = "identification.reject"   // a person denies access
	opTokenIssue             = "token.issue"             // the authorization server issues an access token
	opCredentialIssue        = "credential.issue"        // the wallet receives a credential
	opCredentialRevoke       = "credential.revoke"       // the portal revokes a credential
)

// operations is ohvea.business.operations for the issuer. The global meter
// provider binds it once telemetry.Setup has run.
var operations = telemetry.NewOperations()

// count records one operation from its error (telemetry.Record): a
// refusal carries the OAuth 2.0 error code; a failure that is not an OAuth
// error is server_error.
func count(ctx context.Context, operation string, err error) {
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
