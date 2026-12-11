package profile_test

import (
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
)

func TestEveryProfileIsKnownAndLimitedToSixMonths(t *testing.T) {
	if len(profile.IDs()) != 7 {
		t.Fatalf("ids = %v", profile.IDs())
	}
	issue := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	for _, id := range profile.IDs() {
		p, err := profile.Get(id)
		if err != nil || p.ID != id || p.LoTEVersionIdentifier != 1 || p.LoTEType == "" {
			t.Fatalf("%s: %+v %v", id, p, err)
		}
		if got := p.MaxNextUpdate(issue); !got.Equal(time.Date(2027, 6, 11, 10, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: %v", id, got)
		}
	}
	if _, err := profile.Get("nope"); err == nil {
		t.Error("unknown profile")
	}
	p, _ := profile.Get("pid-providers")
	if p.TEInformationURI("ES") != "http://uri.etsi.org/19602/ListOfTrustedEntities/PIDProvider/ES" {
		t.Error(p.TEInformationURI("ES"))
	}
	own, _ := profile.Get("list-of-lists")
	if own.TEInformationURI("ES") != "" {
		t.Error("a profile of our own has a member state URI")
	}
}
