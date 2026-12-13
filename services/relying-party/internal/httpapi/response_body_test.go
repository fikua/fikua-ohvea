package httpapi

import (
	"testing"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

func TestResponseBodyRedirectsOnlyPublicSessions(t *testing.T) {
	resultURI := func(id string) string { return "https://rp.example/oid4vp/v1/result/" + id }

	public := responseBody(session.VerificationSession{SessionID: "s1"}, resultURI)
	if public["redirect_uri"] != "https://rp.example/oid4vp/v1/result/s1" {
		t.Errorf("public session = %v, want its result as redirect_uri", public)
	}
	internal := responseBody(session.VerificationSession{SessionID: "s2", Internal: true}, resultURI)
	if len(internal) != 0 {
		t.Errorf("internal session = %v, want no redirect_uri", internal)
	}
}
