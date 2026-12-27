package oid4vci

// CredentialResponse is the OID4VCI 1.0 Final §8.3 credential-endpoint
// response body.
type CredentialResponse struct {
	Credentials    []map[string]string `json:"credentials,omitempty"`
	TransactionID  string              `json:"transaction_id,omitempty"`
	NotificationID string              `json:"notification_id,omitempty"`
}

// SuccessResponse builds an immediate-issuance CredentialResponse, with one
// credential for each key of the wallet.
func SuccessResponse(credentials ...string) CredentialResponse {
	var out CredentialResponse
	for _, c := range credentials {
		out.Credentials = append(out.Credentials, map[string]string{"credential": c})
	}
	return out
}
