// Package oid4vci holds OID4VCI 1.0 Final protocol types.
package oid4vci

import (
	"encoding/json"
	"time"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/registration"
)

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
	// PreferredClientStatusPeriod is how many seconds the wallet provider has
	// to keep the status of the wallet (TS3 §2.4).
	PreferredClientStatusPeriod int64 `json:"preferred_client_status_period,omitempty"`
	// RevocationEndpoint is of this issuer, not of OID4VCI: a wallet unit
	// revokes the credentials that it got (ARF 3.0 VCR_07a).
	RevocationEndpoint string `json:"credential_revocation_endpoint,omitempty"`
	// IssuerInfo says who registered this issuer, and for what.
	IssuerInfo []IssuerInfo `json:"issuer_info,omitempty"`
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
// batchSize is the most credentials in one answer (batch_credential_issuance).
func BuildCredentialIssuerMetadata(baseURL string, credentialConfigs map[string]any, requestKey *RequestKey, batchSize int) CredentialIssuerMetadata {
	return CredentialIssuerMetadata{
		CredentialIssuer:                  baseURL,
		CredentialEndpoint:                baseURL + "/oid4vci/v1/credential",
		NonceEndpoint:                     baseURL + "/oid4vci/v1/nonce",
		NotificationEndpoint:              baseURL + "/oid4vci/v1/notification",
		CredentialRequestEncryption:       requestKey.Metadata(),
		CredentialResponseEncryption:      responseEncryptionMetadata(),
		BatchCredentialIssuance:           map[string]any{"batch_size": batchSize},
		CredentialConfigurationsSupported: credentialConfigs,
		Display:                           []Display{{Name: "Fikua Ohvea Issuer", Locale: "en"}},
	}
}

// SignedMetadataType is the typ of the signed metadata (OID4VCI 1.0 §12.2.3).
const SignedMetadataType = "openidvci-issuer-metadata+jwt"

// signedMetadataLife is how long a signed answer is valid.
const signedMetadataLife = 24 * time.Hour

// IssuerInfo is one element of issuer_info (ETSI TS 119 472-3 §4.2.3).
type IssuerInfo struct {
	Format string `json:"format"`
	Data   any    `json:"data"`
}

// registrarDataset is the data of the register about this issuer.
type registrarDataset struct {
	Identifier     string                     `json:"identifier"`
	Description    []registration.DatasetText `json:"srvDescription"`
	RegistryURI    string                     `json:"registryURI"`
	PrivacyPolicy  string                     `json:"policyURI,omitempty"`
	ProvidesAttest []registration.Credential  `json:"providesAttestations"`
}

// InfoOf is the issuer_info of the registration certificates of this issuer.
func InfoOf(certs []registration.Certificate) []IssuerInfo {
	var out []IssuerInfo
	for _, c := range certs {
		out = append(out,
			IssuerInfo{Format: "registration_cert", Data: c.Encoded()},
			IssuerInfo{Format: "registrar_dataset", Data: registrarDataset{
				Identifier: c.Subject, Description: registration.Dataset(c.Description()), RegistryURI: c.RegistryURI,
				PrivacyPolicy: c.Privacy, ProvidesAttest: c.Provides,
			}})
	}
	return out
}

// Sign returns the metadata as a JWT signed with the access certificate of the
// issuer: what a wallet needs to know who the issuer is (ETSI TS 119 472-3
// ISS-MDATA-4.2.1).
func (m CredentialIssuerMetadata) Sign(key *accesscert.Key, now time.Time) (string, error) {
	document, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	claims := map[string]any{}
	if err := json.Unmarshal(document, &claims); err != nil {
		return "", err
	}
	claims["iss"], claims["sub"] = m.CredentialIssuer, m.CredentialIssuer
	claims["iat"], claims["exp"] = now.Unix(), now.Add(signedMetadataLife).Unix()
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return key.SignCompact(SignedMetadataType, payload)
}
