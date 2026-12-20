package issuance

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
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
	if _, _, ok := store.FindByRecordID("rec-pid"); !ok {
		t.Error("no status list entry")
	}

	cred, err := s.buildSDJWTCredential(s.issuerKey, walletKey(t), def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sdjwtPayload(t, cred)["status"]; !ok {
		t.Error("the SD-JWT VC has no status claim")
	}
	mdocCred, err := s.buildMdocCredential(s.issuerKey, walletKey(t), def.Scheme.SchemaFor(registryclient.FormatMDoc), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if !mdocElements(t, mdocCred)["status"] {
		t.Error("the mdoc has no status element")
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
	if _, _, ok := store.FindByRecordID("rec-padro"); ok {
		t.Error("a short-lived credential took a status list entry")
	}

	cred, err := s.buildSDJWTCredential(s.issuerKey, walletKey(t), def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := sdjwtPayload(t, cred)["status"]; ok {
		t.Errorf("the SD-JWT VC has a status claim: %v", v)
	}
	mdocCred, err := s.buildMdocCredential(s.issuerKey, walletKey(t), def.Scheme.SchemaFor(registryclient.FormatMDoc), completed(t, s), time.Hour, status)
	if err != nil {
		t.Fatal(err)
	}
	if mdocElements(t, mdocCred)["status"] {
		t.Error("the mdoc has a status element")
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
