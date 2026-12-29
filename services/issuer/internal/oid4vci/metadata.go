// Package oid4vci holds OID4VCI 1.0 Final protocol types.
package oid4vci

// CredentialIssuerMetadata is the Credential Issuer Metadata document per
// OID4VCI 1.0 Final §10.2, served at
// /.well-known/openid-credential-issuer.
type CredentialIssuerMetadata struct {
	CredentialIssuer                  string         `json:"credential_issuer"`
	CredentialEndpoint                string         `json:"credential_endpoint"`
	NonceEndpoint                     string         `json:"nonce_endpoint"`
	NotificationEndpoint              string         `json:"notification_endpoint"`
	CredentialRequestEncryption       map[string]any `json:"credential_request_encryption,omitempty"`
	CredentialResponseEncryption      map[string]any `json:"credential_response_encryption,omitempty"`
	BatchCredentialIssuance           map[string]any `json:"batch_credential_issuance,omitempty"`
	CredentialConfigurationsSupported map[string]any `json:"credential_configurations_supported"`
	Display                           []Display      `json:"display"`
}

// Display is one locale's display information for the issuer itself.
type Display struct {
	Name   string `json:"name"`
	Locale string `json:"locale"`
}

// BuildCredentialIssuerMetadata assembles the Credential Issuer Metadata
// document. authorization_servers is deliberately omitted: this issuer
// runs its own authorization server, and OID4VCI 1.0 Final §12.2.4 says
// that when the parameter is absent the Credential Issuer's identifier is
// the Authorization Server identifier, whose RFC 8414 metadata a wallet
// then fetches from /.well-known/oauth-authorization-server on this host.
//
// Encryption of the request and of the response is offered, never required: TLS
// already protects both.
//
// batch_credential_issuance is deliberately omitted: this issuer does no batch
// issuance, and advertising it without implementing it is worse than not
// advertising it — the OID4VCI 1.0 Final schema also rejects a declared batch_size of 1 (minimum is 2,
// since a "batch" of one credential isn't a batch), which the Java
// issuer this was ported from got wrong.
func BuildCredentialIssuerMetadata(baseURL string, credentialConfigs map[string]any, requestKey *RequestKey) CredentialIssuerMetadata {
	return CredentialIssuerMetadata{
		CredentialIssuer:                  baseURL,
		CredentialEndpoint:                baseURL + "/oid4vci/v1/credential",
		NonceEndpoint:                     baseURL + "/oid4vci/v1/nonce",
		NotificationEndpoint:              baseURL + "/oid4vci/v1/notification",
		CredentialRequestEncryption:       requestKey.Metadata(),
		CredentialResponseEncryption:      responseEncryptionMetadata(),
		CredentialConfigurationsSupported: credentialConfigs,
		Display:                           []Display{{Name: "Fikua Ohvea Issuer", Locale: "en"}},
	}
}
