package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Each card has its own holder key, as in the Ohvea wallet.
func personCard(t *testing.T, given, birthdate, city string) sdjwtAccCard {
	t.Helper()
	return sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", given), sdjwtAccDisclose("birthdate", birthdate),
		sdjwtAccDisclose("address", sdjwtAccObject{"locality": city}))
}

type twoResult struct {
	Status      string                    `json:"status"`
	Claims      map[string]any            `json:"claims"`
	Credentials map[string]map[string]any `json:"credentials"`
	SamePerson  string                    `json:"same_person_by"`
}

// presentTwo asks for two credentials and answers with first and second.
func presentTwo(t *testing.T, samePerson []string, first, second sdjwtAccCard) (code int, wallet string, result twoResult) {
	t.Helper()
	api := newSDJWTAccAPI(t)
	claims := []string{"given_name", "birthdate", "address", "address.locality"}
	status, created := api.create(t, sdjwtAccObject{"same_person": samePerson, "credentials": []any{
		sdjwtAccObject{"id": "pid", "credential_type": sdjwtAccVCT, "claims": claims},
		sdjwtAccObject{"id": "padro", "credential_type": sdjwtAccVCT, "claims": claims},
	}})
	if status != http.StatusCreated {
		t.Fatalf("create = %d", status)
	}
	request := api.request(t, created["request_uri"])
	token := string(sdjwtAccJSON(sdjwtAccObject{
		"pid": []string{first.presentation(t, request)}, "padro": []string{second.presentation(t, request)},
	}))
	rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {token}})
	poll := httptest.NewRequest(http.MethodGet, "/oid4vp/v1/result/"+created["session_id"], nil)
	poll.Header.Set("Authorization", "Bearer "+created["result_token"])
	if err := json.Unmarshal(api.do(poll).Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return rec.Code, rec.Body.String(), result
}

func TestTwoCredentialsWithTheirOwnKeys(t *testing.T) {
	// Many times: the result must not depend on the order of a Go map.
	for range 10 {
		code, wallet, result := presentTwo(t, nil, personCard(t, "Ada", "1815-12-10", "London"), personCard(t, "Ada L.", "1815-12-10", "Barcelona"))
		if code != http.StatusOK || result.SamePerson != "presentation" {
			t.Fatalf("%d %s, %+v", code, wallet, result)
		}
		if got, want := string(sdjwtAccJSON(result.Claims)), `{"address":{"locality":"London"},"birthdate":"1815-12-10","given_name":"Ada"}`; got != want {
			t.Fatalf("claims = %s, want those of the first credential: %s", got, want)
		}
		if got, want := string(sdjwtAccJSON(result.Credentials)), `{"padro":{"address":{"locality":"Barcelona"},"birthdate":"1815-12-10","given_name":"Ada L."},"pid":{"address":{"locality":"London"},"birthdate":"1815-12-10","given_name":"Ada"}}`; got != want {
			t.Fatalf("credentials = %s, want %s", got, want)
		}
	}
}

func TestTwoCredentialsWithTheSameData(t *testing.T) {
	ada := func() sdjwtAccCard { return personCard(t, "Ada", "1815-12-10", "London") }
	for name, test := range map[string]struct {
		same   []string
		second sdjwtAccCard
		code   int
	}{
		"equal":                   {[]string{"given_name", "birthdate"}, ada(), http.StatusOK},
		"equal inside an object":  {[]string{"address.locality"}, ada(), http.StatusOK},
		"the second is different": {[]string{"given_name", "birthdate"}, personCard(t, "Ada", "1999-09-09", "London"), http.StatusBadRequest},
		"different in an object":  {[]string{"address.locality"}, personCard(t, "Ada", "1815-12-10", "Barcelona"), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			code, wallet, result := presentTwo(t, test.same, ada(), test.second)
			if code != test.code {
				t.Fatalf("%d %s, want %d", code, wallet, test.code)
			}
			if code == http.StatusOK {
				if result.SamePerson != "attributes" {
					t.Errorf("same_person_by = %q", result.SamePerson)
				}
				return
			}
			if result.Claims != nil || result.Credentials != nil || !strings.Contains(wallet, "same person") {
				t.Errorf("%s, %+v", wallet, result)
			}
			for _, value := range []string{"1999", "1815", "Barcelona", "London"} {
				if strings.Contains(wallet, value) {
					t.Errorf("the refusal says a personal value: %s", wallet)
				}
			}
		})
	}
}

func TestASessionOfSeveralCredentialsThatCannotBeChecked(t *testing.T) {
	credential := func(id string, claims ...string) sdjwtAccObject {
		return sdjwtAccObject{"id": id, "credential_type": sdjwtAccVCT, "claims": claims}
	}
	for name, body := range map[string]sdjwtAccObject{
		"two with the same id":       {"credentials": []any{credential("a", "x"), credential("a", "y")}},
		"no id":                      {"credentials": []any{credential("", "x")}},
		"one does not ask the claim": {"same_person": []string{"x"}, "credentials": []any{credential("a", "x"), credential("b", "y")}},
		"only one credential":        {"same_person": []string{"x"}, "credentials": []any{credential("a", "x")}},
		"without the credentials":    {"same_person": []string{"given_name"}},
	} {
		if code, _ := newSDJWTAccAPI(t).create(t, body); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
}

// The holder of an SD-JWT VC can hide the part of the address that is different.
func TestAnObjectCannotShowThatItIsTheSamePerson(t *testing.T) {
	ada := personCard(t, "Ada", "1815-12-10", "London")
	code, wallet, result := presentTwo(t, []string{"address"}, ada, ada)
	if code != http.StatusBadRequest || !strings.Contains(wallet, "not a single value") || result.Claims != nil {
		t.Errorf("%d %s, %+v", code, wallet, result)
	}
}

// With one credential the answer is the one of always.
func TestOneCredentialHasNoFieldsOfSeveral(t *testing.T) {
	outcome := newSDJWTAccAPI(t).present(t, []string{"given_name"}, personCard(t, "Ada", "1815-12-10", "London"))
	if want := `{"status":"success","claims":{"given_name":"Ada"}}`; strings.TrimSpace(outcome.client) != want {
		t.Errorf("result = %s, want %s", outcome.client, want)
	}
}
