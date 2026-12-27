package sdjwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
)

// opened is a credential, and its disclosures by digest.
type opened struct {
	payload map[string]any
	byHash  map[string][]any
}

func open(t *testing.T, b *Builder) opened {
	t.Helper()
	raw, err := b.VCT("urn:test").Issuer("https://issuer.test").Build()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(raw, "~")
	o := opened{byHash: map[string][]any{}}
	decode(t, strings.Split(parts[0], ".")[1], &o.payload)
	for _, d := range parts[1 : len(parts)-1] {
		var content []any
		decode(t, d, &content)
		o.byHash[Disclosure{Encoded: d}.Digest()] = content
	}
	return o
}

func decode(t *testing.T, encoded string, into any) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// hidden returns the disclosures of the _sd of an object, by name.
func (o opened) hidden(t *testing.T, object any) map[string]any {
	t.Helper()
	digests, _ := object.(map[string]any)["_sd"].([]any)
	out := map[string]any{}
	var order []string
	for _, digest := range digests {
		order = append(order, digest.(string))
		content := o.byHash[digest.(string)]
		if len(content) != 3 {
			t.Fatalf("the digest %v has the disclosure %v", digest, content)
		}
		out[content[1].(string)] = content[2]
	}
	if !slices.IsSorted(order) {
		t.Errorf("the order of the digests says which claim is which: %v", order)
	}
	return out
}

func newBuilder(t *testing.T) *Builder {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.NewRemote(private, nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewBuilder(key)
}

func TestEachPartIsDisclosedOnItsOwn(t *testing.T) {
	o := open(t, newBuilder(t).
		SelectiveClaim("given_name", "Ada").
		SelectiveClaim("nationalities", []string{"ES", "FR"}).
		SelectiveClaim("place_of_birth", []Member{{"country", "ES", true}, {"locality", "Barcelona", true}}).
		ObjectClaim("address", []Member{{"country", "FR", true}, {"locality", "Paris", true}}))

	for _, name := range []string{"given_name", "nationalities", "place_of_birth", "address"} {
		if _, ok := o.payload[name]; ok {
			t.Errorf("%s is visible", name)
		}
	}
	top := o.hidden(t, o.payload)
	if len(top) != 4 || top["given_name"] != "Ada" || len(o.byHash) != 10 {
		t.Fatalf("top = %v, %d disclosures", top, len(o.byHash))
	}
	if got := o.hidden(t, top["place_of_birth"]); !reflect.DeepEqual(got, map[string]any{"country": "ES", "locality": "Barcelona"}) {
		t.Errorf("place_of_birth = %v", got)
	}
	if got := o.hidden(t, top["address"]); !reflect.DeepEqual(got, map[string]any{"country": "FR", "locality": "Paris"}) {
		t.Errorf("address = %v", got)
	}
	var countries []any
	for _, element := range top["nationalities"].([]any) {
		content := o.byHash[element.(map[string]any)["..."].(string)]
		if len(content) != 2 {
			t.Fatalf("an element has the disclosure %v", content)
		}
		countries = append(countries, content[1])
	}
	if !reflect.DeepEqual(countries, []any{"ES", "FR"}) {
		t.Errorf("nationalities = %v", countries)
	}
}

func TestAnObjectWithAVisibleMemberIsVisible(t *testing.T) {
	o := open(t, newBuilder(t).ObjectClaim("address", []Member{{"country", "ES", false}, {"locality", "Barcelona", true}}))
	address, _ := o.payload["address"].(map[string]any)
	if address["country"] != "ES" || o.hidden(t, address)["locality"] != "Barcelona" || o.payload["_sd"] != nil {
		t.Errorf("payload = %v", o.payload)
	}
}

func TestACredentialWithNothingToHide(t *testing.T) {
	o := open(t, newBuilder(t).PlainClaim("a", "b"))
	if o.payload["_sd"] != nil || o.payload["_sd_alg"] != nil || o.payload["a"] != "b" {
		t.Errorf("payload = %v", o.payload)
	}
}

// Without a random salt for each disclosure, or with the digests in the order of
// the claims, a verifier can guess what is not disclosed.
func TestTheDigestsSayNothing(t *testing.T) {
	names := strings.Split("h g f e d c b a", " ")
	members := make([]Member, len(names))
	for i, name := range names {
		members[i] = Member{name, "the same", true}
	}
	o := open(t, newBuilder(t).SelectiveClaim("object", members).SelectiveClaim("list", []string{"ES", "ES", "ES"}))
	salts := map[string]bool{}
	for _, content := range o.byHash {
		salt, _ := content[0].(string)
		if raw, err := base64.RawURLEncoding.DecodeString(salt); err != nil || len(raw) != 16 {
			t.Errorf("salt %q: %v", salt, err)
		}
		salts[salt] = true
	}
	if len(o.byHash) != 13 || len(salts) != 13 {
		t.Errorf("%d disclosures have %d salts", len(o.byHash), len(salts))
	}
	object, _ := o.hidden(t, o.payload)["object"].(map[string]any)
	var digests []string
	for _, digest := range object["_sd"].([]any) {
		digests = append(digests, digest.(string))
	}
	if len(digests) != 8 || !slices.IsSorted(digests) {
		t.Errorf("digests of the object = %v", digests)
	}
}
