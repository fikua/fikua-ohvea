package oidcserver

import (
	"context"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func TestReleasedClaimsOnlyWhenEnabledAndListed(t *testing.T) {
	disclosed := map[string]any{"given_name": "Erika", "family_name": "Mustermann", "nationalities": []any{"DE"}}

	if got := (releasedClaims{enabled: false, names: []string{"given_name"}}).from(disclosed); got != nil {
		t.Errorf("disabled: %v", got)
	}
	if got := (releasedClaims{enabled: true}).from(disclosed); got != nil {
		t.Errorf("no claims listed: %v", got)
	}
	got := (releasedClaims{enabled: true, names: []string{"given_name", "birthdate"}}).from(disclosed)
	if len(got) != 1 || got["given_name"] != "Erika" {
		t.Errorf("enabled = %v, want only given_name (birthdate was not disclosed, family_name not listed)", got)
	}
}

func TestIDTokenCarriesOnlyReleasedClaims(t *testing.T) {
	s := &Storage{}
	ar := &authRequest{subject: "pseudonym-1", claims: map[string]any{"given_name": "Erika"}}
	info := &oidc.UserInfo{}
	if err := s.SetUserinfoFromRequest(context.Background(), info, ar, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	if info.Subject != "pseudonym-1" || info.Claims["given_name"] != "Erika" {
		t.Fatalf("userinfo = %+v", info)
	}

	plain := &oidc.UserInfo{}
	_ = s.SetUserinfoFromRequest(context.Background(), plain, &authRequest{subject: "pseudonym-2"}, []string{"openid"})
	if plain.Subject != "pseudonym-2" || len(plain.Claims) != 0 {
		t.Fatalf("without release: %+v", plain)
	}
}
