// Package config loads this service's configuration from environment
// variables.
package config

import (
	"errors"
	"os"
	"strings"
	"time"
)

// Config holds the issuer's runtime configuration.
type Config struct {
	Addr                    string
	BaseURL                 string
	AttestationRegistryURL  string
	RegistryRefreshInterval time.Duration
	// IssuableSchemes is the explicit allowlist of attestation-registry
	// scheme ids (AttestationScheme.ID, e.g. "urn:eudi:pid:1") this issuer
	// will build credential configurations for. The registry may define
	// schemes this issuer has no business issuing (prototypes, other
	// services' credentials) — this list is what this issuer has actually
	// decided to issue, not "whatever the registry happens to publish".
	IssuableSchemes []string
	// CertsDir holds the local key material:
	//   - issuer-cert.pem + issuer-key.pem, the credential-signing key. If
	//     either is missing, the issuer fails to start (see
	//     internal/crypto.LoadFromPEM) — there is no ephemeral fallback.
	//     Ignored when DSSURL is set — remote signing takes over instead,
	//     and is what every real deployment should use.
	//   - as-key.pem, the EC P-256 key the in-process authorization server
	//     signs access tokens with (always required, never DSS-held; see
	//     internal/crypto.LoadAuthServerKey).
	CertsDir string
	// Registrations are the services of this issuer in the register, as
	// <identifier>/<service> (FIKUA_REGISTRATIONS). Their registration
	// certificates go in the metadata. The access certificate that signs the
	// metadata is access-key.pem and access-cert.pem, in CertsDir.
	Registrations []string
	// RegistrarURL is the register of wallet-relying parties.
	RegistrarURL string
	// WalletProvidersListURL is the trusted list (LoTE) of the Wallet
	// Providers whose attestations (WIA) authenticate a wallet.
	WalletProvidersListURL string
	// ListSignerFile is a PEM certificate, the signer of the trusted lists.
	// Empty: the signer of the Ohvea sandbox lists.
	ListSignerFile string
	// TestWalletProvidersFile is a PEM file of Wallet Providers accepted
	// besides the list, for conformance tests and local development.
	TestWalletProvidersFile string
	// SelfDeclared lets a person write the data of a credential, that nobody
	// checks (FIKUA_SELF_DECLARED_DATA=1): demos and conformance tests only.
	SelfDeclared bool
	// PIDLogin identifies the person of a padró with their PID, in the OpenID
	// Provider of the relying party. An empty client turns it off.
	PIDLoginIssuer   string
	PIDLoginClientID string
	PIDLoginScope    string
	// PIDLoginWallets are the origins of the wallets that can get a credential
	// this way (FIKUA_PID_LOGIN_WALLETS): the answer goes only to them.
	PIDLoginWallets []string
	// DisclosurePoliciesFile holds the embedded disclosure policies. Empty: the
	// ones of the sandbox.
	DisclosurePoliciesFile string
	// ResidentsFile is the register of the padró. Empty: invented people.
	ResidentsFile string
	// KeyLevel is the lowest protection of a wallet key that this issuer
	// accepts (ISO/IEC 18045), declared in a Key Attestation. "none" accepts
	// keys without one.
	KeyLevel string
	// DSSURL, if non-empty, switches this issuer to remote signing via
	// Fikua Sign (CSC v2.1) at this base URL
	// (e.g. "https://dss.fikua.com"), instead of the local
	// CertsDir/PEM key. DSSClientID/DSSClientSecret authenticate as
	// one CSC tenant; DSSCredentialID/DSSCredentialPassword identify and
	// authorize that tenant's signing credential.
	DSSURL                string
	DSSClientID           string
	DSSClientSecret       string
	DSSCredentialID       string
	DSSCredentialPassword string
	// SchemeSigners are the Fikua Sign credentials of the schemes that do
	// not sign with the default one above (FIKUA_SIGNERS). Every other
	// issuable scheme, and the status list, use the default credential.
	SchemeSigners []SchemeSigner
	// DBURL, if non-empty, switches issuance-record persistence to
	// Postgres (a Go-native DSN, e.g. "postgres://fikua:pass@fikua-lab-issuer-db:5432/fikua_lab_issuer"
	// — NOT the JDBC URL format fikua-lab's Java services use). Empty
	// falls back to an in-memory store (data lost on restart), which is
	// fine for local development but not for a real deployment.
	DBURL string
	// Operators is the identity provider of the operator routes (create
	// an offer, list issuance records, revoke). With no issuer set, those
	// routes refuse every request.
	Operators Operators
}

// Operators names the identity provider whose access tokens open the
// operator routes: Keycloak, realm ohvea (FIKUA_OPERATOR_*).
type Operators struct {
	// Issuer is the realm's URL, the expected `iss`. Empty closes the routes.
	Issuer string
	// Audience is the expected `aud`; this issuer's base URL by default.
	Audience string
	// Group is the group an operator belongs to.
	Group string
	// JWKSURL is where the realm's keys are; Keycloak's certs endpoint of
	// Issuer by default. In a deployment, Keycloak's address on the
	// internal network.
	JWKSURL string

	// The issuer portal's backend (BFF): the realm's confidential client.
	// All four set, or none (no sessions: only Bearer tokens).
	ClientID     string
	ClientSecret string
	// SessionKey encrypts the session cookies: 32 bytes, base64.
	SessionKey string
	// PortalURL is the issuer portal, the only origin with a session.
	PortalURL string
	// TokenURL is the realm's token endpoint; Keycloak's of Issuer by
	// default. In a deployment, Keycloak on the internal network.
	TokenURL string
}

// Sessions tells whether the portal's backend is configured.
func (o Operators) Sessions() bool {
	return o.ClientID != "" || o.ClientSecret != "" || o.SessionKey != "" || o.PortalURL != ""
}

// Validate refuses a partial configuration.
func (o Operators) Validate() error {
	if !o.Sessions() {
		return nil
	}
	if o.Issuer == "" || o.ClientID == "" || o.ClientSecret == "" || o.SessionKey == "" || o.PortalURL == "" {
		return errors.New("operator sessions need FIKUA_OPERATOR_ISSUER, _CLIENT_ID, _CLIENT_SECRET, _SESSION_KEY and _PORTAL_URL")
	}
	return nil
}

// Load reads configuration from environment variables, applying defaults
// where unset.
func Load() Config {
	return Config{
		Addr:                    ListenAddr(),
		BaseURL:                 getenv("FIKUA_BASE_URL", "https://ohvea-issuer.fikua.com"),
		AttestationRegistryURL:  getenv("FIKUA_ATTESTATION_REGISTRY_URL", "https://ohvea-attestation-registry.fikua.com"),
		RegistryRefreshInterval: 5 * time.Minute,
		IssuableSchemes:         splitCSV(getenv("FIKUA_ISSUABLE_SCHEMES", "urn:eudi:pid:1,urn:fikua:padro:barcelona:1")),
		CertsDir:                getenv("FIKUA_CERTS_DIR", "./certs"),
		Registrations:           splitCSV(getenv("FIKUA_REGISTRATIONS", "")),
		RegistrarURL:            getenv("FIKUA_REGISTRAR_URL", "https://ohvea-registrar.fikua.com"),
		WalletProvidersListURL:  getenv("FIKUA_WALLET_PROVIDERS_LIST_URL", "https://ohvea-trust.fikua.com/lote/wallet-providers"),
		ListSignerFile:          getenv("FIKUA_LIST_SIGNER_FILE", ""),
		TestWalletProvidersFile: getenv("FIKUA_TEST_WALLET_PROVIDERS_FILE", ""),
		SelfDeclared:            getenv("FIKUA_SELF_DECLARED_DATA", "") == "1",
		PIDLoginIssuer:          strings.TrimRight(getenv("FIKUA_PID_LOGIN_ISSUER", "https://ohvea-relying-party.fikua.com/oidc/v1"), "/"),
		PIDLoginClientID:        getenv("FIKUA_PID_LOGIN_CLIENT_ID", ""),
		PIDLoginScope:           getenv("FIKUA_PID_LOGIN_SCOPE", "padro_issuance_pid"),
		PIDLoginWallets:         splitCSV(getenv("FIKUA_PID_LOGIN_WALLETS", "https://ohvea-wallet.fikua.com")),
		DisclosurePoliciesFile:  getenv("FIKUA_DISCLOSURE_POLICIES_FILE", ""),
		ResidentsFile:           getenv("FIKUA_RESIDENTS_FILE", ""),
		KeyLevel:                getenv("FIKUA_KEY_LEVEL", "iso_18045_basic"),
		DSSURL:                  getenv("FIKUA_DSS_URL", ""),
		DSSClientID:             getenv("FIKUA_DSS_CLIENT_ID", ""),
		DSSClientSecret:         getenv("FIKUA_DSS_CLIENT_SECRET", ""),
		DSSCredentialID:         getenv("FIKUA_DSS_CREDENTIAL_ID", ""),
		DSSCredentialPassword:   getenv("FIKUA_DSS_CREDENTIAL_PASSWORD", ""),
		SchemeSigners:           schemeSigners(getenv("FIKUA_SIGNERS", "")),
		DBURL:                   getenv("FIKUA_DB_URL", ""),
		Operators:               operators(getenv("FIKUA_BASE_URL", "https://ohvea-issuer.fikua.com")),
	}
}

func operators(baseURL string) Operators {
	issuer := strings.TrimSuffix(getenv("FIKUA_OPERATOR_ISSUER", ""), "/")
	jwks, token := "", ""
	if issuer != "" {
		jwks = issuer + "/protocol/openid-connect/certs"
		token = issuer + "/protocol/openid-connect/token"
	}
	return Operators{
		Issuer:       issuer,
		Audience:     getenv("FIKUA_OPERATOR_AUDIENCE", baseURL),
		Group:        getenv("FIKUA_OPERATOR_GROUP", "issuer-operators"),
		JWKSURL:      getenv("FIKUA_OPERATOR_JWKS_URL", jwks),
		ClientID:     getenv("FIKUA_OPERATOR_CLIENT_ID", ""),
		ClientSecret: getenv("FIKUA_OPERATOR_CLIENT_SECRET", ""),
		SessionKey:   getenv("FIKUA_OPERATOR_SESSION_KEY", ""),
		PortalURL:    strings.TrimSuffix(getenv("FIKUA_OPERATOR_PORTAL_URL", ""), "/"),
		TokenURL:     getenv("FIKUA_OPERATOR_TOKEN_URL", token),
	}
}

func splitCSV(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ListenAddr is the address the server listens on (ADDR, default :8080).
func ListenAddr() string { return getenv("ADDR", ":8080") }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// SchemeSigner is the Fikua Sign credential one scheme signs with: a
// provider role with its own seal (for example the PuB-EAA provider for the
// Padro), as its own CSC user.
type SchemeSigner struct {
	SchemeID           string
	Name               string
	ClientID           string
	ClientSecret       string
	CredentialID       string
	CredentialPassword string
}

// schemeSigners reads FIKUA_SIGNERS, a comma-separated list of
// <scheme id>=<NAME>. For each NAME, FIKUA_DSS_<NAME>_CLIENT_ID,
// _CLIENT_SECRET, _CREDENTIAL_ID and _CREDENTIAL_PASSWORD give the
// credential. Validate reports what is missing.
func schemeSigners(v string) []SchemeSigner {
	var out []SchemeSigner
	for _, entry := range splitCSV(v) {
		schemeID, name, _ := strings.Cut(entry, "=")
		name = strings.ToUpper(strings.TrimSpace(name))
		prefix := "FIKUA_DSS_" + name + "_"
		out = append(out, SchemeSigner{
			SchemeID:           strings.TrimSpace(schemeID),
			Name:               name,
			ClientID:           os.Getenv(prefix + "CLIENT_ID"),
			ClientSecret:       os.Getenv(prefix + "CLIENT_SECRET"),
			CredentialID:       os.Getenv(prefix + "CREDENTIAL_ID"),
			CredentialPassword: os.Getenv(prefix + "CREDENTIAL_PASSWORD"),
		})
	}
	return out
}

// ValidateSigners checks the scheme signers: each one names an issuable
// scheme once, has a name and all four values, and needs DSSURL.
func (c Config) ValidateSigners() error {
	var problems []string
	seen := map[string]bool{}
	for _, s := range c.SchemeSigners {
		switch {
		case s.SchemeID == "" || s.Name == "":
			problems = append(problems, "FIKUA_SIGNERS entries are <scheme id>=<NAME>")
		case !contains(c.IssuableSchemes, s.SchemeID):
			problems = append(problems, s.SchemeID+" is not in FIKUA_ISSUABLE_SCHEMES")
		case seen[s.SchemeID]:
			problems = append(problems, s.SchemeID+" has two signers")
		case s.ClientID == "" || s.ClientSecret == "" || s.CredentialID == "" || s.CredentialPassword == "":
			problems = append(problems, "FIKUA_DSS_"+s.Name+"_CLIENT_ID, _CLIENT_SECRET, _CREDENTIAL_ID and _CREDENTIAL_PASSWORD are all required")
		}
		seen[s.SchemeID] = true
	}
	if len(c.SchemeSigners) > 0 && c.DSSURL == "" {
		problems = append(problems, "FIKUA_SIGNERS needs FIKUA_DSS_URL")
	}
	if len(problems) > 0 {
		return errors.New("signers: " + strings.Join(problems, "; "))
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
