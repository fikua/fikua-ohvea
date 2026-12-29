package verifier

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
)

type fakeUses map[string]error

func (f fakeUses) Use(_ context.Context, id string) (registration.Certificate, error) {
	err, ok := f[id]
	if !ok {
		return registration.Certificate{}, registration.ErrNotRegistered
	}
	if err != nil {
		return registration.Certificate{}, err
	}
	var cert registration.Certificate
	if err := json.Unmarshal([]byte(`{"sub":"NTRES-RP","registry_uri":"https://registrar.example","privacy_policy":"https://rp.example/privacy",
		"srv_description":[[{"lang":"en","value":"A portal"}]],"purpose":[{"lang":"en","value":"Sign in"}],"intended_use_id":"`+id+`",
		"credentials":[{"format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claim":[{"path":["given_name"]},{"path":["address"]},{"path":["nationalities",null]}]}]}`), &cert); err != nil {
		return registration.Certificate{}, err
	}
	cert.Raw = "a.b.c"
	if id == "deep" {
		for _, path := range [][]any{{"degrees", nil, "type"}, {"titles", float64(1)}} {
			claim := cert.Credentials[0].Claim[0]
			claim.Path = path
			cert.Credentials[0].Claim = append(cert.Credentials[0].Claim, claim)
		}
	}
	return cert, nil
}

func pid(claims ...string) []CredentialRequest {
	return []CredentialRequest{{ID: "pid", CredentialType: "urn:eudi:pid:1", Claims: claims}}
}

func TestOnlyWhatIsRegistered(t *testing.T) {
	s := newTestService(t).WithRegistration(fakeUses{"sign-in": nil, "deep": nil, "down": errors.New("registrar down")})
	for name, tc := range map[string]struct {
		use         string
		credentials []CredentialRequest
		status      int // 0: accepted
	}{
		"a registered claim":              {"sign-in", pid("given_name"), 0},
		"inside a registered object":      {"sign-in", pid("address.locality"), 0},
		"a registered list":               {"sign-in", pid("nationalities"), 0},
		"the whole use":                   {"sign-in", nil, 0},
		"a claim that is not there":       {"sign-in", pid("given_name", "family_name"), 400},
		"a credential that is not there":  {"sign-in", []CredentialRequest{{ID: "x", CredentialType: "urn:other:1"}}, 400},
		"another format":                  {"sign-in", []CredentialRequest{{ID: "x", CredentialType: "urn:eudi:pid:1", Format: "mso_mdoc"}}, 400},
		"a list with one part registered": {"deep", pid("degrees"), 400},
		"another part of that list":       {"deep", pid("degrees.grade"), 400},
		"a list with one item registered": {"deep", pid("titles"), 400},
		"the other claims of that use":    {"deep", pid("given_name"), 0},
		"a whole use with such a list":    {"deep", nil, 400},
		"no intended use":                 {"", pid("given_name"), 400},
		"an unknown use":                  {"other", pid("given_name"), 400},
		"the registrar does not answer":   {"down", pid("given_name"), 503},
	} {
		_, err := s.CreateSession(context.Background(), CreateSessionRequest{IntendedUse: tc.use, Credentials: tc.credentials})
		var exc *oauth2.Exception
		switch {
		case tc.status == 0 && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.status != 0 && (!errors.As(err, &exc) || exc.HTTPStatus != tc.status):
			t.Errorf("%s: %v, want %d", name, err, tc.status)
		}
	}
}

func TestTheRequestSaysWhoAndWhy(t *testing.T) {
	s := newTestService(t).WithRegistration(fakeUses{"sign-in": nil})
	created, err := s.CreateSession(context.Background(), CreateSessionRequest{IntendedUse: "sign-in"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.GetRequestObject(created.SessionID, "")
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.ParseInsecure([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var info []any
	if err := token.Get("verifier_info", &info); err != nil || len(info) != 2 {
		t.Fatalf("verifier_info = %v, %v", info, err)
	}
	dataset, cert := info[0].(map[string]any), info[1].(map[string]any)
	data := dataset["data"].(map[string]any)
	if dataset["format"] != "registrar_dataset" || data["identifier"] != "NTRES-RP" || data["intendedUseIdentifier"] != "sign-in" ||
		data["policyURI"] != "https://rp.example/privacy" || data["registryURI"] == nil || data["purpose"] == nil || data["srvDescription"] == nil {
		t.Errorf("dataset = %v", dataset)
	}
	for member, want := range map[string]string{"srvDescription": "A portal", "purpose": "Sign in"} {
		if text := data[member].([]any)[0].(map[string]any); text["lang"] != "en" || text["content"] != want {
			t.Errorf("%s = %v", member, text)
		}
	}
	if cert["format"] != "registration_cert" || cert["data"] != "YS5iLmM" {
		t.Errorf("certificate = %v", cert)
	}
	var query struct {
		Credentials []struct {
			Claims []struct{ Path []string }
		}
	}
	var dcql any
	if err := token.Get("dcql_query", &dcql); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(dcql)
	if err := json.Unmarshal(b, &query); err != nil || len(query.Credentials) != 1 || len(query.Credentials[0].Claims) != 3 {
		t.Errorf("the whole use is not asked for: %s", b)
	}
}
