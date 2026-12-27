package oid4vci

import (
	"encoding/json"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// CredentialRequest is the OID4VCI §7.2 credential-endpoint request body.
type CredentialRequest struct {
	Format                       string              `json:"format,omitempty"`
	CredentialConfigurationID    string              `json:"credential_configuration_id,omitempty"`
	CredentialIdentifier         string              `json:"credential_identifier,omitempty"`
	Proof                        *Proof              `json:"proof,omitempty"`
	Proofs                       map[string][]string `json:"proofs,omitempty"`
	CredentialResponseEncryption json.RawMessage     `json:"credential_response_encryption,omitempty"`
}

// Proof is the draft singular proof format: {"proof_type": "jwt", "jwt": "..."}.
type Proof struct {
	ProofType string `json:"proof_type"`
	JWT       string `json:"jwt"`
}

// KeyProofs are the key proofs of a request, of one type.
type KeyProofs struct {
	JWTs []string
	// Attestation is the Key Attestation of an attestation proof.
	Attestation string
}

// KeyProofs returns the proofs of the request: the plural "proofs" of OID4VCI
// 1.0, or the older singular "proof".
func (r CredentialRequest) KeyProofs() (KeyProofs, error) {
	if len(r.Proofs) > 1 {
		return KeyProofs{}, oauth2.BadRequest(oauth2.InvalidProof, "proofs must have one proof type")
	}
	for kind, proofs := range r.Proofs {
		switch {
		case kind == "jwt" && len(proofs) > 0:
			return KeyProofs{JWTs: proofs}, nil
		case kind == "attestation" && len(proofs) == 1:
			return KeyProofs{Attestation: proofs[0]}, nil
		}
		return KeyProofs{}, oauth2.BadRequest(oauth2.InvalidProof, "proof_type must be jwt, or attestation with one element")
	}
	if r.Proof != nil && r.Proof.ProofType == "jwt" && r.Proof.JWT != "" {
		return KeyProofs{JWTs: []string{r.Proof.JWT}}, nil
	}
	return KeyProofs{}, oauth2.BadRequest(oauth2.InvalidProof, "A key proof is required")
}
