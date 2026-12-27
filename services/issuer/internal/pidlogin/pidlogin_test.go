package pidlogin_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin/pidlogintest"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
)

func TestLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(claims map[string]any)
		code   string
		cookie string
		ok     bool
	}{
		"good":                 {ok: true},
		"another code":         {code: "bad"},
		"another nonce":        {change: func(c map[string]any) { c["nonce"] = "x" }},
		"for another client":   {change: func(c map[string]any) { c["aud"] = "other" }},
		"expired":              {change: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		"without exp":          {change: func(c map[string]any) { delete(c, "exp") }},
		"without a birth date": {change: func(c map[string]any) { delete(c, "birthdate") }},
		"of another browser":   {cookie: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			var challenge string
			claims := map[string]any{"aud": "issuer", "exp": time.Now().Add(time.Minute).Unix(), "sub": "s",
				"given_name": "Laia", "family_name": "Puig Serra", "birthdate": "1992-03-14"}
			l := pidlogintest.Provider(t, &challenge, claims)
			redirect, state, err := l.Start("session-1")
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(redirect)
			challenge, claims["nonce"] = u.Query().Get("code_challenge"), u.Query().Get("nonce")
			if u.Query().Get("scope") != "openid pid" || u.Query().Get("state") != state {
				t.Errorf("redirect %s", redirect)
			}
			if tc.change != nil {
				tc.change(claims)
			}
			code, cookie := "good", state
			if tc.code != "" {
				code = tc.code
			}
			if tc.cookie != "" {
				cookie = tc.cookie
			}
			session, person, err := l.Finish(context.Background(), state, cookie, code)
			if tc.ok != (err == nil) {
				t.Fatalf("%v", err)
			}
			if tc.ok && (session != "session-1" || person != residents.Person{GivenName: "Laia", FamilyName: "Puig Serra", BirthDate: "1992-03-14"}) {
				t.Errorf("%s, %+v", session, person)
			}
			if !tc.ok && person != (residents.Person{}) {
				t.Errorf("a failed login gives %+v", person)
			}
			if tc.cookie == "" {
				if _, _, err := l.Finish(context.Background(), state, state, "good"); !errors.Is(err, pidlogin.ErrNotStarted) {
					t.Errorf("a login ended twice: %v", err)
				}
			}
		})
	}
}
