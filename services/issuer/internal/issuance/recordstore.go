package issuance

import (
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// Statuses of a record that was made with a credential offer.
const (
	statusOfferCreated  = "offer_created"
	statusOfferAccepted = "offer_accepted"
	statusOfferRejected = "offer_rejected"
)

// statusIssued: the record became a credential.
const statusIssued = "credential_issued"

// noData is the credential data of a record without any.
const noData = "{}"

// offerOpen reports whether rec's offer still waits for an answer.
func offerOpen(rec Record) bool {
	return rec.Status == statusOfferCreated && time.Since(rec.CreatedAt) <= session.CredentialOfferTTL
}

// RecordStore persists issuance records — either the in-memory Store
// (dev/no-Postgres fallback) or PostgresStore (production). Service only
// depends on this interface, never a concrete store type.
type RecordStore interface {
	SubjectDataPurger
	WalletStore
	ActivationStore
	Create(credentialType, credentialData, sourceType, sourceRef string) Record
	FindByID(id string) (Record, bool)
	FindByIssuerState(issuerState string) (Record, bool)
	UpdateStatus(id, status string)
	// CloseOffer moves an open offer (offerOpen) to status, atomically:
	// of two concurrent calls, one gets true.
	CloseOffer(id, status string) (bool, error)
	UpdateIssuerState(id, issuerState string)
	FindAll(offset, limit int, sortField, sortOrder string) ([]Record, int)
}
