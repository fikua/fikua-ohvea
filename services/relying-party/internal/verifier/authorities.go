package verifier

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"

	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// authorityAKI is the Trusted Authorities Query by Authority Key Identifier
// (OID4VP 1.0 §6.1.1.1), the one HAIP 1.0 §5 requires.
const authorityAKI = "aki"

// checkAuthoritiesQuery refuses a query that this Verifier could not check on
// the answer: another type than aki, or a value that is not base64url.
func checkAuthoritiesQuery(authorities []session.DCQLTrustedAuthority) error {
	for _, authority := range authorities {
		if authority.Type != authorityAKI {
			return oauth2.BadRequest(oauth2.InvalidRequest, "trusted_authorities: only the type aki is supported")
		}
		if len(authority.Values) == 0 {
			return oauth2.BadRequest(oauth2.InvalidRequest, "trusted_authorities: values is empty")
		}
		for _, value := range authority.Values {
			if id, err := base64.RawURLEncoding.DecodeString(value); err != nil || len(id) == 0 {
				return oauth2.BadRequest(oauth2.InvalidRequest, "trusted_authorities: a value is not base64url")
			}
		}
	}
	return nil
}

// checkAuthorities refuses a credential of an issuer that the query did not
// ask for: the wallet filters by it, and the Verifier checks the answer
// (OID4VP 1.0 §8.6). One of the identifiers in the verified path from the
// issuer to the trusted list is enough.
func checkAuthorities(cred session.DCQLCredentialQuery, issuer trust.Provider, chain []*x509.Certificate) error {
	if len(cred.TrustedAuthorities) == 0 {
		return nil
	}
	for _, id := range issuer.AuthorityKeyIDs(chain) {
		value := base64.RawURLEncoding.EncodeToString(id)
		for _, authority := range cred.TrustedAuthorities {
			if slices.Contains(authority.Values, value) {
				return nil
			}
		}
	}
	return errors.New("the issuer of the credential is not one of the requested trusted_authorities")
}
