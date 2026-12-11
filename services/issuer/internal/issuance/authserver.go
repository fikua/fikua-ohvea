package issuance

import (
	"context"
	"encoding/json"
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

// FindByIssuerState resolves the record a credential offer's issuer_state
// was minted for (see Service.TriggerIssuance).
func (a *AuthServerRecords) FindByIssuerState(_ context.Context, issuerState string) (string, bool, error) {
	rec, ok := a.records.FindByIssuerState(issuerState)
	if !ok {
		return "", false, nil
	}
	return rec.ID, true, nil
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
