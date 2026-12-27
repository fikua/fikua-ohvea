// Package audit emits the audit events of the Fikua Lab credential issuer and
// counts its business operations (Fikua observability convention, OBS-09 and
// OBS-12). The platform Collector archives the events, locked, for five years;
// the catalogue was reviewed on 2026-11-16 (Oriol Canadés):
//
//	event.name          when                                   attributes
//	issuance.created    an issuance record and its offer exist   issuance.id, scheme.id, operator.id
//	offer.accepted      a person accepted a credential offer      issuance.id
//	offer.rejected      a person rejected a credential offer      issuance.id
//	credential.issued   a credential was signed for the wallet    issuance.id, scheme.id, format
//	credential.revoked  an issued credential was revoked         issuance.id, operator.id or reason
//	auth.rejected       a credential or token request was refused reason (the OAuth2 error code)
//	token.issued        an access token was issued               client.id
//	identity.verified   the operator completed a holder identification  —
//	identity.rejected   the operator rejected a holder identification   —
//
// operator.id is the Keycloak id (`sub`) of the operator who asked: an
// opaque id, not a name or an e-mail address.
//
// Never the credential data, a token, a proof or an IP address.
package audit

import (
	"context"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/metric"
)

// attrIssuanceID names the issuance record in an event.
const attrIssuanceID = "issuance.id"

const (
	scope       = "fikua-lab-issuer/audit"
	counterName = "issuer.business.operations"
)

func IssuanceCreated(ctx context.Context, issuanceID, schemeID, operatorID string) {
	Emit(ctx, "issuance.created", attribute.String(attrIssuanceID, issuanceID), attribute.String("scheme.id", schemeID),
		attribute.String("operator.id", operatorID))
	Count(ctx, "issuance.create", "success", "")
}

// OfferAnswered records a person's answer to a credential offer. It does
// not say who the person is: the issuer does not check it.
func OfferAnswered(ctx context.Context, issuanceID string, accepted bool) {
	answer := "rejected"
	if accepted {
		answer = "accepted"
	}
	Emit(ctx, "offer."+answer, attribute.String(attrIssuanceID, issuanceID))
	Count(ctx, "offer.answer", answer, "")
}

func CredentialIssued(ctx context.Context, issuanceID, schemeID, format string) {
	Emit(ctx, "credential.issued", attribute.String(attrIssuanceID, issuanceID),
		attribute.String("scheme.id", schemeID), attribute.String("format", format))
	Count(ctx, "credential.issue", "success", "")
}

func CredentialRevoked(ctx context.Context, issuanceID, operatorID string) {
	Emit(ctx, "credential.revoked", attribute.String(attrIssuanceID, issuanceID), attribute.String("operator.id", operatorID))
	Count(ctx, "credential.revoke", "success", "")
}

// CredentialRevokedWithWallet records a credential that was revoked because its
// Wallet Provider revoked the wallet: no operator did it.
func CredentialRevokedWithWallet(ctx context.Context, issuanceID string) {
	Emit(ctx, "credential.revoked", attribute.String(attrIssuanceID, issuanceID), attribute.String("reason", "wallet_revoked"))
	Count(ctx, "credential.revoke", "success", "")
}

// CredentialRevokedByPerson records a credential that its holder revoked from
// the wallet.
func CredentialRevokedByPerson(ctx context.Context, issuanceID string) {
	Emit(ctx, "credential.revoked", attribute.String(attrIssuanceID, issuanceID), attribute.String("reason", "holder_request"))
	Count(ctx, "credential.revoke", "success", "")
}

// CredentialRejected records a refused credential request with its OAuth2 error code.
func CredentialRejected(ctx context.Context, reason string) {
	Emit(ctx, "auth.rejected", attribute.String("reason", reason))
	Count(ctx, "credential.issue", "rejected", reason)
}

// TokenIssued records an access token issued to clientID.
func TokenIssued(ctx context.Context, clientID string) {
	Emit(ctx, "token.issued", attribute.String("client.id", clientID))
	Count(ctx, "token.issue", "success", "")
}

// IdentityVerified records a completed holder identification.
func IdentityVerified(ctx context.Context) {
	Emit(ctx, "identity.verified")
	Count(ctx, "identity.verify", "verified", "")
}

// IdentityRejected records a rejected holder identification.
func IdentityRejected(ctx context.Context) {
	Emit(ctx, "identity.rejected")
	Count(ctx, "identity.verify", "rejected", "")
}

// TokenRejected records a refused token request with its OAuth2 error code.
func TokenRejected(ctx context.Context, reason string) {
	Emit(ctx, "auth.rejected", attribute.String("reason", reason))
	Count(ctx, "token.issue", "rejected", reason)
}

// Emit sends one audit event: an OpenTelemetry log record with
// event.domain = audit and the catalogue attributes. It never fails the caller.
func Emit(ctx context.Context, name string, attrs ...attribute.KeyValue) {
	var r log.Record
	r.SetSeverity(log.SeverityInfo)
	r.SetSeverityText("INFO")
	r.SetBody(attribute.StringValue(name))
	r.AddAttributes(attribute.String("event.domain", "audit"), attribute.String("event.name", name))
	r.AddAttributes(attrs...)
	global.GetLoggerProvider().Logger(scope).Emit(ctx, r)
}

var (
	counterOnce sync.Once
	counter     metric.Int64Counter
)

// Count adds one business operation to the service's counter (OBS-09).
// errorType is set only when the operation failed or was refused.
func Count(ctx context.Context, operation, outcome, errorType string) {
	counterOnce.Do(func() {
		counter, _ = otel.GetMeterProvider().Meter(scope).Int64Counter(counterName,
			metric.WithDescription("Business operations, by operation and outcome"),
			metric.WithUnit("{operation}"))
	})
	if counter == nil {
		return
	}
	attrs := []attribute.KeyValue{attribute.String("operation", operation), attribute.String("outcome", outcome)}
	if errorType != "" {
		attrs = append(attrs, attribute.String("error.type", errorType))
	}
	counter.Add(ctx, 1, metric.WithAttributes(attrs...))
}
