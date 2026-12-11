// Package config loads this service's configuration from environment
// variables.
package config

import "os"

// Config holds the relying party's runtime configuration.
type Config struct {
	Addr string
	// BaseURL is this service's own externally-visible URL: the base of the
	// OpenID Provider's issuer identifier (BaseURL + /oidc/v1), and the
	// default of VerifierBaseURL.
	BaseURL string
	// CertsDir holds idp-cert.pem + idp-key.pem, the EC P-256 key the
	// OpenID Provider signs ID Tokens with. If either is missing, the
	// service fails to start (see internal/crypto.LoadFromPEM) — there is
	// no ephemeral fallback. This is deliberately a plain local key, not a
	// Fikua DSS credential: DSS-held keys are for eIDAS-relevant
	// signatures, not for an ID Token nobody outside this ecosystem ever
	// validates.
	CertsDir string
	// VerifierBaseURL is the OID4VP Verifier's own identifier: the host
	// part becomes the `client_id` wallets check the Request Object's x5c
	// SAN against, and it prefixes the response_uri/request_uri wallets
	// call back on. Separate from BaseURL because the Verifier and the
	// OpenID Provider are two distinct roles that may sit on different
	// hostnames even while sharing this process — defaults to BaseURL when
	// unset.
	VerifierBaseURL string
	// DSS* configure the Fikua Digital Signature Service (CSC v2.0)
	// credential the OID4VP Request Object (JAR, RFC 9101) is signed with.
	// Unlike the ID Token key above, this signature *is*
	// eIDAS-relevant: a wallet decides whether to release the holder's
	// attributes based on it, so the key belongs in the DSS's HSM behind
	// a real certificate rather than in a PEM file next to the binary.
	// DSSURL empty means no Verifier signing key is configured and the
	// OID4VP routes are not registered at all (see cmd/idp/main.go) —
	// there is no ephemeral-key fallback, matching this service's
	// fail-loud-or-not-at-all stance on signing keys everywhere else.
	DSSURL          string
	DSSClientID     string
	DSSClientSecret string
	// DSSVerifierCredentialID names the DSS credential for *this* role.
	// Deliberately distinct from fikua-lab-issuer's FIKUA_DSS_CREDENTIAL_ID
	// (which that service leaves undefaulted): the issuer's credential
	// signs credentials as an eIDAS QTSP-adjacent Issuer, this one signs
	// Authorization Requests as a Relying Party. Sharing one credential
	// across both roles would make a Verifier compromise indistinguishable
	// from an Issuer compromise.
	DSSVerifierCredentialID string
	DSSCredentialPassword   string
	// OIDCClientsPath, if set, points at the YAML registry of classic web
	// Relying Parties (see internal/oidcclients) allowed to use this
	// OpenID Provider's OpenID Connect Core endpoints (internal/oidcserver). Empty means
	// that bridge is entirely disabled — no /oidc/v1/* routes registered
	// at all, matching DSSURL's own "absent config means absent feature"
	// stance. Requires the OID4VP Verifier (DSSURL) to also be configured,
	// since every registered client's login method is presenting a
	// credential to it — see oidcserver.New's own check.
	OIDCClientsPath string
}

// Load reads configuration from environment variables, applying defaults
// where unset.
func Load() Config {
	return Config{
		Addr:                    ListenAddr(),
		BaseURL:                 getenv("FIKUA_BASE_URL", "https://ohvea-relying-party.fikua.com"),
		CertsDir:                getenv("FIKUA_CERTS_DIR", "./certs"),
		VerifierBaseURL:         getenv("FIKUA_VERIFIER_BASE_URL", getenv("FIKUA_BASE_URL", "https://ohvea-relying-party.fikua.com")),
		DSSURL:                  getenv("FIKUA_DSS_URL", ""),
		DSSClientID:             getenv("FIKUA_DSS_CLIENT_ID", ""),
		DSSClientSecret:         getenv("FIKUA_DSS_CLIENT_SECRET", ""),
		DSSVerifierCredentialID: getenv("FIKUA_DSS_VERIFIER_CREDENTIAL_ID", "fikua-verifier-001"),
		DSSCredentialPassword:   getenv("FIKUA_DSS_CREDENTIAL_PASSWORD", ""),
		OIDCClientsPath:         getenv("OIDC_CLIENTS_PATH", ""),
	}
}

// ListenAddr is the address the server listens on (ADDR, default :8080).
func ListenAddr() string { return getenv("ADDR", ":8080") }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
