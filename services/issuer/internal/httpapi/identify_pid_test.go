package httpapi

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin/pidlogintest"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
)

func TestWithoutAnOfferTheIssuerDoesNotTakeWrittenData(t *testing.T) {
	e := newEnv(t, pidRegistry{}, &capturingRecords{})
	e.h.Identification(nil, false)
	w := newWallet(t, "wallet-1")
	_, session := e.identify(t, w)
	page := e.get(t, "/identify/?session="+url.QueryEscape(session), "")
	html(t, page, 200)
	if strings.Contains(page.body, "given_name") || strings.Contains(page.body, "Identify with your PID</button>") || !strings.Contains(page.body, "in person") {
		t.Errorf("page %s", page.body)
	}
	html(t, e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"given_name": "Eve"}), nil), 400)
	html(t, e.postForm(t, "/identify/pid", identifyForm(session, nil), nil), 400)
}

func TestAWrongActivationCode(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{byState: map[string]string{"offer-1": "rec-1"}})
	_, session := e.openOffer(t, newWallet(t, "wallet-1"), "offer-1")
	for _, code := range []string{"", "00000000"} {
		page := e.postForm(t, "/identify/accept", identifyForm(session, map[string]string{"activation_code": code}), nil)
		html(t, page, 422)
		if !strings.Contains(page.body, "Tries left: 4") {
			t.Errorf("page %s", page.body)
		}
	}
	if r := e.postForm(t, "/identify/accept", identifyForm(session, map[string]string{"activation_code": " 12345678 "}), nil); r.status != http.StatusSeeOther {
		t.Errorf("the right code after a wrong one: %d", r.status)
	}
}

func TestIdentificationWithThePID(t *testing.T) {
	for name, tc := range map[string]struct {
		birthdate string
		code      string
		noCookie  bool
		status    int
		want      string
	}{
		"a resident":           {"1992-03-14", "good", false, 303, ""},
		"not a resident":       {"1992-03-15", "good", false, 403, "nobody with this name"},
		"the PID is not given": {"1992-03-14", "", false, 502, "could not be checked"},
		"from another browser": {"1992-03-14", "good", true, 400, "did not start"},
	} {
		t.Run(name, func(t *testing.T) {
			records := &capturingRecords{}
			e := newEnv(t, pidRegistry{}, records)
			var challenge string
			claims := map[string]any{"aud": "issuer", "exp": time.Now().Add(time.Minute).Unix(), "sub": "s",
				"given_name": "Laia", "family_name": "Puig Serra", "birthdate": tc.birthdate}
			register, err := residents.Load("")
			if err != nil {
				t.Fatal(err)
			}
			e.h.Identification(map[string]ByPID{"urn:eudi:pid:1": {Login: pidlogintest.Provider(t, &challenge, claims), Register: register}}, true)
			_, session := e.identify(t, newWallet(t, "wallet-1"))
			html(t, e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"given_name": "Eve"}), nil), 400)

			start := e.postForm(t, "/identify/pid", identifyForm(session, nil), nil)
			if start.status != http.StatusSeeOther {
				t.Fatalf("start = %d %s", start.status, start.body)
			}
			u, _ := url.Parse(start.header.Get("Location"))
			challenge, claims["nonce"] = u.Query().Get("code_challenge"), u.Query().Get("nonce")
			cookie, _, _ := strings.Cut(start.header.Get("Set-Cookie"), ";")
			if tc.noCookie {
				cookie = ""
			}
			back := e.get(t, pidCallbackPath+"?"+url.Values{"state": {u.Query().Get("state")}, "code": {tc.code}}.Encode(), cookie)
			if back.status != tc.status || !strings.Contains(back.body, tc.want) {
				t.Fatalf("callback = %d %s", back.status, back.body)
			}
			if tc.status == 303 && (records.data["given_name"] != "Laia" || !strings.Contains(back.header.Get("Location"), "/oid4vci/v1/authorize?")) {
				t.Errorf("data %v, location %s", records.data, back.header.Get("Location"))
			}
			if tc.status != 303 && records.data != nil {
				t.Errorf("a record was made: %v", records.data)
			}
		})
	}
}
