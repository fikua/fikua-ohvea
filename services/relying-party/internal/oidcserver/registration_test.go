package oidcserver

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// askedUses records the uses that the bridge asks for.
type askedUses struct{ ids []string }

func (a *askedUses) Use(_ context.Context, id string) (registration.Certificate, error) {
	a.ids = append(a.ids, id)
	if id != "sign-in" {
		return registration.Certificate{}, registration.ErrNotRegistered
	}
	cert := registration.Certificate{Raw: "a.b.c", IntendedUse: id}
	err := json.Unmarshal([]byte(`{"credentials":[{"format":"dc+sd-jwt","meta":{"vct_values":["eu.europa.ec.eudi.pid.1"]},"claim":[{"path":["given_name"]}]}]}`), &cert)
	return cert, err
}

func TestALoginNamesTheRegisteredUseOfItsScope(t *testing.T) {
	uses := &askedUses{}
	sessions := session.NewStore()
	b := newBridge(t, sessions, newTestVerifierService(t, sessions).WithRegistration(uses))
	b.start(t)
	if len(uses.ids) == 0 || slices.ContainsFunc(uses.ids, func(id string) bool { return id != "sign-in" }) {
		t.Errorf("uses asked for: %v", uses.ids)
	}
}
