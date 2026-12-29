package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/config"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

// seen is a ledger that knows how many certificates are in force.
type seen struct {
	regcert.Memory
	inForce int
}

func (s *seen) Sync(ctx context.Context, ids []string) (map[string]int64, error) {
	s.inForce = len(ids)
	return s.Memory.Sync(ctx, ids)
}

// The changes and the certificates are of the same service: a suspension revokes.
func TestTheServiceRevokesWithASuspension(t *testing.T) {
	const base = "https://registrar.example"
	reg, err := register.Load(data.Register, base)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sign.NewDev(reg.CertificateProvider.Name, reg.CertificateProvider.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	ledger := &seen{}
	open := func(next http.HandlerFunc) http.HandlerFunc { return next }
	handler, err := service(t.Context(), config.Config{BaseURL: base, InfoURL: base + "/"}, reg, seal, seal, &changes.Memory{}, ledger, open)
	if err != nil {
		t.Fatal(err)
	}
	before := ledger.inForce
	if before == 0 {
		t.Fatal("the start gives no indexes")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/operator/wrp/NTRES-SANDBOXRP/services/demo-portal/status", strings.NewReader(`{"status":"suspended","reason":"r"}`)))
	if w.Code != http.StatusNoContent || ledger.inForce >= before {
		t.Errorf("%d %s: %d certificates in force, %d before", w.Code, w.Body, ledger.inForce, before)
	}
}
