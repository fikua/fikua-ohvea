package httpapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/disclosure"
)

func TestPublicPages(t *testing.T) {
	e := newEnv(t, pidRegistry{}, nil)
	policies := disclosure.Policies{"urn:eudi:pid:1": {
		ID: "https://i.test" + disclosure.PathPrefix + "one", Description: "For the town hall.",
		RelyingParties: []disclosure.RelyingParty{{Identifier: "NTRES-A", Service: "s", Name: "Town hall"}},
	}}
	var failure error
	e.h.Inform(func(context.Context) ([]string, error) { return []string{"Provider <A>"}, failure }, policies)

	page := e.get(t, "/wallets", "")
	html(t, page, 200)
	if !strings.Contains(page.body, "Provider &lt;A&gt;") {
		t.Errorf("wallets %s", page.body)
	}
	page = e.get(t, disclosure.PathPrefix+"one", "")
	html(t, page, 200)
	if !strings.Contains(page.body, "Town hall (NTRES-A, s)") {
		t.Errorf("policy %s", page.body)
	}
	if r := e.get(t, disclosure.PathPrefix+"two", ""); r.status != 404 {
		t.Errorf("an unknown policy = %d", r.status)
	}
	if r := e.get(t, "/.well-known/openid-credential-issuer", ""); !strings.Contains(r.body, `"embedded_disclosure_policy":{"id":"https://i.test/disclosure-policies/one"`) {
		t.Errorf("metadata %s", r.body)
	}
	failure = errors.New("down")
	if r := e.get(t, "/wallets", ""); r.status != 503 {
		t.Errorf("without the list = %d", r.status)
	}
}
