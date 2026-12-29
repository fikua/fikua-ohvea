package httpapi

import (
	"net/http"
	"net/http/httptest"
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
		wallet    string
		status    int
		want      string
	}{
		"a resident":                        {"1992-03-14", "good", false, "https://wallet.test", 303, ""},
		"not a resident":                    {"1992-03-15", "good", false, "https://wallet.test", 403, "nobody with this name"},
		"the PID is not given":              {"1992-03-14", "", false, "https://wallet.test", 502, "could not be checked"},
		"a page that is not a known wallet": {"1992-03-14", "good", false, "https://other.test", 400, ""},
		"from another browser":              {"1992-03-14", "good", true, "https://wallet.test", 400, "did not start"},
		"the wallet without https":          {"1992-03-14", "good", false, "http://wallet.test", 400, ""},
		"another port of the wallet":        {"1992-03-14", "good", false, "https://wallet.test:8443", 400, ""},
		"the wallet, written another way":   {"1992-03-14", "good", false, "https://Wallet.test:443/", 303, ""},
		"no wallet":                         {"1992-03-14", "good", false, "", 400, ""},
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
			e.h.Identification(map[string]ByPID{"urn:eudi:pid:1": {Login: pidlogintest.Provider(t, &challenge, claims), Register: register, Wallets: []string{tc.wallet}}}, true)
			_, session := e.identify(t, newWallet(t, "wallet-1"))
			html(t, e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"given_name": "Eve"}), nil), 400)

			start := e.postForm(t, "/identify/pid", identifyForm(session, nil), nil)
			if tc.status == 400 && !tc.noCookie {
				html(t, start, 400)
				return
			}
			if start.status != http.StatusSeeOther {
				t.Fatalf("start = %d %s", start.status, start.body)
			}
			u, _ := url.Parse(start.header.Get("Location"))
			challenge, claims["nonce"] = u.Query().Get("code_challenge"), u.Query().Get("nonce")
			set := (&http.Response{Header: start.header}).Cookies()[0]
			if !set.HttpOnly || !set.Secure || set.SameSite != http.SameSiteLaxMode || set.Path != pidCallbackPath || set.MaxAge != 600 {
				t.Errorf("cookie %+v", set)
			}
			cookie := set.Name + "=" + set.Value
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

func TestTheIdentificationGoesOnInTheBrowserThatStartedIt(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{byState: map[string]string{"offer-1": "rec-1"}})
	_, session := e.openOffer(t, newWallet(t, "wallet-1"), "offer-1")
	own := e.browser
	accept := identifyForm(session, map[string]string{"activation_code": "12345678"})
	for name, browser := range map[string]string{"no cookie": "", "another browser": "other"} {
		e.browser = browser
		for _, r := range []reply{
			e.get(t, "/identify/?session="+url.QueryEscape(session), ""),
			e.postForm(t, "/identify/accept", accept, nil),
			e.postForm(t, "/identify/complete", accept, nil),
			e.postForm(t, "/identify/reject", accept, nil),
			e.postForm(t, "/identify/pid", accept, nil),
		} {
			if r.status != http.StatusBadRequest || !strings.Contains(r.body, "did not start") {
				t.Errorf("%s: %d %s", name, r.status, r.body)
			}
		}
	}
	e.browser = own
	// A second tab of the same browser does not end the first one.
	e.openOffer(t, newWallet(t, "wallet-2"), "offer-1")
	if e.browser != own {
		t.Error("the browser got another secret")
	}
	if r := e.postForm(t, "/identify/accept", accept, nil); r.status != http.StatusSeeOther {
		t.Errorf("own browser: %d %s", r.status, r.body)
	}
}

// The session ends, or is of another browser, while the person is at the provider.
func TestTheWayBackFromThePIDChecksTheSession(t *testing.T) {
	e := newEnv(t, pidRegistry{}, &capturingRecords{})
	var challenge string
	claims := map[string]any{"aud": "issuer", "exp": time.Now().Add(time.Minute).Unix(), "sub": "s",
		"given_name": "Laia", "family_name": "Puig Serra", "birthdate": "1992-03-14"}
	register, err := residents.Load("")
	if err != nil {
		t.Fatal(err)
	}
	e.h.Identification(map[string]ByPID{"urn:eudi:pid:1": {Login: pidlogintest.Provider(t, &challenge, claims), Register: register, Wallets: []string{"https://wallet.test"}}}, true)
	_, session := e.identify(t, newWallet(t, "wallet-1"))
	start := e.postForm(t, "/identify/pid", identifyForm(session, nil), nil)
	u, _ := url.Parse(start.header.Get("Location"))
	challenge, claims["nonce"] = u.Query().Get("code_challenge"), u.Query().Get("nonce")
	cookie, _, _ := strings.Cut(start.header.Get("Set-Cookie"), ";")
	e.browser = "other"
	back := e.get(t, pidCallbackPath+"?"+url.Values{"state": {u.Query().Get("state")}, "code": {"good"}}.Encode(), cookie)
	if back.status != http.StatusBadRequest || !strings.Contains(back.body, "did not start") {
		t.Errorf("%d %s", back.status, back.body)
	}
}

func TestTheCookieOfTheBrowser(t *testing.T) {
	w := httptest.NewRecorder()
	secret := browserSecret(w, httptest.NewRequest(http.MethodGet, "/", nil))
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-identify" || c.Value != secret || len(secret) < 26 || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("%+v", c)
	}
}

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Wallet.test:443/cb":    "https://wallet.test",
		"https://wallet.test:8443":      "https://wallet.test:8443",
		"http://wallet.test:80/cb":      "http://wallet.test",
		"http://wallet.test:443":        "http://wallet.test:443",
		"https://wallet.f\u0130kua.com": "", // ToLower gives an ASCII i, a browser does not
		"https://wallet.f%C4%B0kua.com": "",
		"https://wallet.fi\u212aua.com": "",
		"https://xn--wllet-hra.test/cb": "https://xn--wllet-hra.test",
		"https://:443":                  "",
		"wallet.test":                   "",
	} {
		if got := origin(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}
