package issuance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

func statusService(t *testing.T) (*Service, StatusListStore) {
	t.Helper()
	store := NewStore()
	s := NewService("https://issuer.test", newKey(t), session.NewStore(), store, store, nil,
		Credentials{Catalogue: pidCatalogue{}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}})
	return s, store
}

// sdjwtPayload returns the issuer-signed payload of an SD-JWT VC.
func sdjwtPayload(t *testing.T, cred string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(strings.Split(cred, "~")[0], ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

// mdocElements returns the element identifiers of an mdoc namespace.
func mdocElements(t *testing.T, cred string) map[string]bool {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(cred)
	if err != nil {
		t.Fatal(err)
	}
	var issuerSigned struct {
		NameSpaces map[string][]cbor.Tag `cbor:"nameSpaces"`
	}
	if err := cbor.Unmarshal(raw, &issuerSigned); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, tag := range issuerSigned.NameSpaces[ns] {
		var item struct {
			ID string `cbor:"elementIdentifier"`
		}
		if err := cbor.Unmarshal(tag.Content.([]byte), &item); err != nil {
			t.Fatal(err)
		}
		ids[item.ID] = true
	}
	return ids
}

// mdocStatus returns the status of the MSO, where the verifier looks for it.
func mdocStatus(t *testing.T, cred string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(cred)
	if err != nil {
		t.Fatal(err)
	}
	var issuerSigned struct {
		IssuerAuth []cbor.RawMessage `cbor:"issuerAuth"`
	}
	var payload []byte
	var tagged cbor.Tag
	var mso struct {
		Status map[string]any `cbor:"status"`
	}
	for _, err := range []error{
		cbor.Unmarshal(raw, &issuerSigned), cbor.Unmarshal(issuerSigned.IssuerAuth[2], &payload),
		cbor.Unmarshal(payload, &tagged), cbor.Unmarshal(tagged.Content.([]byte), &mso),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return mso.Status
}

func TestARevocableCredentialHasAStatus(t *testing.T) {
	s, store := statusService(t)
	def := pidScheme()
	def.Rulebook.Revocation = "attestation_status_list"

	status, err := s.allocateStatus(def, "rec-pid")
	if err != nil {
		t.Fatal(err)
	}
	if status == nil || status.uri != "https://issuer.test/oid4vci/v1/status-list/pid" {
		t.Fatalf("status = %+v", status)
	}
	if _, ok := store.StatusOf("rec-pid"); !ok {
		t.Error("no status list entry")
	}

	cred, err := s.buildSDJWTCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sdjwtPayload(t, cred)["status"]; !ok {
		t.Error("the SD-JWT VC has no status claim")
	}
	mdocCred, err := s.buildMdocCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatMDoc), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprint(map[any]any{"idx": status.idx, "uri": status.uri})
	if got := fmt.Sprint(mdocStatus(t, mdocCred)["status_list"]); got != want {
		t.Errorf("the status of the MSO is %s, want %s", got, want)
	}
	if mdocElements(t, mdocCred)["status"] {
		t.Error("the status is an element of the mdoc")
	}
}

func TestAShortLivedCredentialHasNoStatus(t *testing.T) {
	s, store := statusService(t)
	def := pidScheme()
	def.Rulebook.Revocation = registryclient.RevocationShortLived

	status, err := s.allocateStatus(def, "rec-padro")
	if err != nil {
		t.Fatal(err)
	}
	if status != nil {
		t.Fatalf("status = %+v, want none", status)
	}
	if _, ok := store.StatusOf("rec-padro"); ok {
		t.Error("a short-lived credential took a status list entry")
	}

	cred, err := s.buildSDJWTCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := sdjwtPayload(t, cred)["status"]; ok {
		t.Errorf("the SD-JWT VC has a status claim: %v", v)
	}
	mdocCred, err := s.buildMdocCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatMDoc), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if status := mdocStatus(t, mdocCred); status != nil {
		t.Errorf("the mdoc has a status: %v", status)
	}
}

func TestOnlyAShortLivedRulebookIsNotRevocable(t *testing.T) {
	for method, want := range map[registryclient.RevocationMethod]bool{
		registryclient.RevocationShortLived: false,
		"attestation_status_list":           true,
		"attestation_revocation_list":       true,
		"":                                  true,
	} {
		if got := (registryclient.AttestationRulebook{Revocation: method}).Revocable(); got != want {
			t.Errorf("Revocable(%q) = %v, want %v", method, got, want)
		}
	}
}

// revocationCatalogue issues pidScheme with the given revocation method.
type revocationCatalogue struct {
	method registryclient.RevocationMethod
}

func (c revocationCatalogue) Resolve(id string) (registryclient.Definition, *registryclient.FormatSchema, bool) {
	def, schema, ok := pidCatalogue{}.Resolve(id)
	def.Rulebook.Revocation = c.method
	return def, schema, ok
}

// credentialRequest is the call of a wallet for one record of the catalogue's
// scheme.
type credentialRequest struct {
	token, dpop string
	body        map[string]any
}

func newCredentialRequest(t *testing.T, method registryclient.RevocationMethod) (credentialRequest, *Service) {
	t.Helper()
	const base = oauth2test.BaseURL
	asKey := oauth2test.LoadASKey(t)
	keys := jwk.NewSet()
	if err := keys.AddKey(asKey.PublicJWK()); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	s := NewService(base, newKey(t), session.NewStore(), store, store, accesstoken.New(base, base, keys, noRevocations{}),
		Credentials{Catalogue: revocationCatalogue{method}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}})
	res, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:eudi:pid:1", CredentialData: subjectInput()})
	if err != nil {
		t.Fatal(err)
	}

	dpop := oauth2test.NewKey(t)
	tok, _, err := oauth2.NewMinter(asKey, base, base).Mint(oauth2.AccessTokenClaims{
		IssuanceRecordID: res.IssuanceID, ClientID: "wallet-1", DPoPKey: oauth2test.PublicJWK(t, dpop),
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := s.GenerateNonce(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	holder := oauth2test.NewKey(t)
	proofJWT := oauth2test.SignJWT(t, oauth2test.Opts{Typ: "openid4vci-proof+jwt", JWK: oauth2test.PublicJWK(t, holder), Signer: holder},
		map[string]any{"aud": base, "iat": time.Now().Unix(), "nonce": nonce})
	return credentialRequest{token: tok, dpop: proof(t, dpop, "/oid4vci/v1/credential", tok), body: map[string]any{
		"credential_configuration_id": "urn:eudi:pid:1",
		"proofs":                      map[string]any{"jwt": []string{proofJWT}},
	}}, s
}

// issue runs the whole credential request for one record of the
// catalogue's scheme and returns the issued SD-JWT VC.
func issue(t *testing.T, method registryclient.RevocationMethod) (string, *Service) {
	t.Helper()
	req, s := newCredentialRequest(t, method)
	body, _ := json.Marshal(req.body)
	raw, mediaType, err := s.Credential(context.Background(), req.token, req.dpop, "application/json", body)
	if err != nil || mediaType != "application/json" {
		t.Fatalf("%s, %v", mediaType, err)
	}
	return credentialIn(t, raw), s
}

func credentialIn(t *testing.T, response []byte) string {
	t.Helper()
	var out struct {
		Credentials []struct {
			Credential string `json:"credential"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(response, &out); err != nil || len(out.Credentials) != 1 {
		t.Fatalf("response = %s", response)
	}
	return out.Credentials[0].Credential
}

func TestOnlyARevocableIssuedCredentialCarriesAStatus(t *testing.T) {
	cred, _ := issue(t, "attestation_status_list")
	if _, ok := sdjwtPayload(t, cred)["status"]; !ok {
		t.Error("a revocable credential was issued without a status")
	}
	cred, _ = issue(t, registryclient.RevocationShortLived)
	if v, ok := sdjwtPayload(t, cred)["status"]; ok {
		t.Errorf("a short-lived credential was issued with a status: %v", v)
	}
}

func TestAShortLivedCredentialCannotBeRevoked(t *testing.T) {
	s, _ := statusService(t)
	res, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:eudi:pid:1", CredentialData: subjectInput()})
	if err != nil {
		t.Fatal(err)
	}
	s.issuances.UpdateStatus(res.IssuanceID, "credential_issued")
	if err := s.RevokeCredential(res.IssuanceID); err == nil || !strings.Contains(err.Error(), "short-lived") {
		t.Errorf("error = %v", err)
	}
}

// brokenStatusList fails every allocation.
type brokenStatusList struct{ StatusListStore }

func (brokenStatusList) AllocateIdx(string, time.Time) (int64, error) {
	return 0, errors.New("disk full")
}

func TestAFailedAllocationIsReported(t *testing.T) {
	s := NewService("https://issuer.test", newKey(t), session.NewStore(), NewStore(), brokenStatusList{NewStore()}, nil,
		Credentials{Catalogue: pidCatalogue{}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}})
	if _, err := s.allocateStatus(pidScheme(), "rec-1"); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("error = %v", err)
	}
}
