package issuance

import (
	"context"
	"encoding/json"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// AuthServerRecords adapts the issuance-record store to the port the
// in-process authorization server consumes (authserver.IssuanceRecords),
// so the AS never touches the store directly.
type AuthServerRecords struct {
	records RecordStore
}

// NewAuthServerRecords builds the adapter over records.
func NewAuthServerRecords(records RecordStore) *AuthServerRecords {
	return &AuthServerRecords{records: records}
}

// FindOffer resolves the offer an issuer_state was minted for (see
// Service.TriggerIssuance).
func (a *AuthServerRecords) FindOffer(_ context.Context, issuerState string) (authserver.Offer, bool, error) {
	rec, ok := a.records.FindByIssuerState(issuerState)
	if !ok {
		return authserver.Offer{}, false, nil
	}
	return authserver.Offer{RecordID: rec.ID, CredentialType: rec.CredentialType, Open: offerOpen(rec)}, true, nil
}

// CloseOffer records the person's answer to an offer.
func (a *AuthServerRecords) CloseOffer(_ context.Context, recordID string, accepted bool) (bool, error) {
	status := statusOfferRejected
	if accepted {
		status = statusOfferAccepted
	}
	return a.records.CloseOffer(recordID, status)
}

// CreateRecord stores a new issuance record holding the credential data
// the identification flow collected. Unlike Service.TriggerIssuance it
// creates no credential offer: the wallet is already mid-authorization.
func (a *AuthServerRecords) CreateRecord(_ context.Context, credentialType string, credentialData map[string]any, sourceType, sourceRef string) (string, error) {
	if credentialData == nil {
		credentialData = map[string]any{}
	}
	data, err := json.Marshal(credentialData)
	if err != nil {
		return "", err
	}
	return a.records.Create(credentialType, string(data), sourceType, sourceRef).ID, nil
}

// KeepWallet implements authserver.IssuanceRecords.
func (a *AuthServerRecords) KeepWallet(ctx context.Context, recordID string, status walletunit.Status) error {
	return a.records.KeepWallet(ctx, recordID, status)
}
