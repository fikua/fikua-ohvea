package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func (a sdjwtAccAPI) createWith(t *testing.T, body string) (int, map[string]string) {
	t.Helper()
	rec := a.do(httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", strings.NewReader(body)))
	var created map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	return rec.Code, created
}

func (a sdjwtAccAPI) result(t *testing.T, session map[string]string, token, code string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/oid4vp/v1/result/"+session["session_id"]+"?"+url.Values{"response_code": {code}}.Encode(), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return a.do(req).Body.String()
}

// The client of the API gives the page where the person comes back. The result
// counts only with the code that came back there.
func TestSameDeviceSessionOfAnAPIClient(t *testing.T) {
	api := newSDJWTAccAPI(t)
	code, session := api.createWith(t, `{"credential_type":"`+sdjwtAccVCT+`","claims":["given_name"],"redirect_uri":"https://client.example.test/back?lang=ca"}`)
	if code != http.StatusCreated {
		t.Fatalf("session = %d %v", code, session)
	}
	for _, value := range session {
		if strings.Contains(value, "response_code") {
			t.Fatalf("the creator already has the code: %v", session)
		}
	}
	request := api.request(t, session["request_uri"])
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven))
	rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {card.presentation(t, request)}})
	var answer map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("the wallet got %d %s", rec.Code, rec.Body)
	}
	back, err := url.Parse(answer["redirect_uri"])
	if err != nil || back.Host != "client.example.test" || back.Query().Get("lang") != "ca" || len(back.Query().Get("response_code")) < 22 {
		t.Fatalf("redirect_uri = %q", answer["redirect_uri"])
	}
	right := back.Query().Get("response_code")

	token := session["result_token"]
	for name, try := range map[string][2]string{"no code": {token, ""}, "a wrong code": {token, "wrong"}, "no token": {"", right}, "another token": {"wrong", right}} {
		if got := api.result(t, session, try[0], try[1]); !strings.Contains(got, "pending") || strings.Contains(got, sdjwtAccGiven) {
			t.Errorf("%s: %s, want pending", name, got)
		}
	}
	if got := api.result(t, session, token, right); !strings.Contains(got, sdjwtAccGiven) {
		t.Errorf("with the code: %s, want the name", got)
	}
}

func TestSessionRefusesAWrongRedirectURI(t *testing.T) {
	api := newSDJWTAccAPI(t)
	for _, uri := range []string{"http://client.example.test/", "javascript:alert(1)", "https://client.example.test/#x", "https://user@client.example.test/", "/back", "https://"} {
		if code, _ := api.createWith(t, `{"redirect_uri":"`+uri+`"}`); code != http.StatusBadRequest {
			t.Errorf("%q = %d, want 400", uri, code)
		}
	}
	if code, _ := api.createWith(t, `{"redirect_uri":"http://localhost:3000/back"}`); code != http.StatusCreated {
		t.Errorf("localhost = %d, want 201", code)
	}
}
