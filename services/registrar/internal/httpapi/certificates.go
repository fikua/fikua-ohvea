package httpapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

// listLife is how long a signed status list is served before a new one. A
// change in the register makes a new one at once.
const listLife = 30 * time.Minute

//go:embed policy.html
var policyPage []byte

// policy serves the registration policy and the certificate policy.
func policy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write(policyPage)
}

// certificates issues the registration certificates with the seal of their
// provider, which is not the registrar's.
type certificates struct {
	issuer regcert.Issuer
	ledger regcert.Ledger
	seal   *sign.Seal
	signed *sign.Answers

	mu      sync.Mutex
	of      *register.Register
	inForce regcert.InForce
	made    time.Time // of list; zero: it needs a new one
	list    string
}

// WithCertificates makes h issue registration certificates signed by seal, with
// the indexes of ledger.
func (h *Handler) WithCertificates(seal *sign.Seal, ledger regcert.Ledger) *Handler {
	c := &certificates{issuer: regcert.New(h.baseURL), ledger: ledger, seal: seal}
	c.signed = sign.NewAnswers(func(payload []byte) ([]byte, error) {
		return seal.SignJAdES(regcert.Type, payload, h.now())
	}, h.now)
	h.certs = c
	return h
}

// registrationCertificate serves the certificate of a service, or of its
// intended use of the query.
func (h *Handler) registrationCertificate(w http.ResponseWriter, r *http.Request) {
	party, ok := h.live.Now().Party(r.PathValue("identifier"))
	if !ok {
		notFound(w)
		return
	}
	inForce, err := h.certs.current(r.Context(), h.live, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	cert, ok := inForce.Find(party, r.PathValue("serviceIdentifier"), r.URL.Query().Get("intendedUseIdentifier"), h.certs.signed.Start())
	if !ok {
		notFound(w)
		return
	}
	payload, err := json.Marshal(cert)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	jws, err := h.certs.signed.Sign(payload)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/"+regcert.Type)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write(jws)
}

// statusList serves the status of every certificate.
func (h *Handler) statusList(w http.ResponseWriter, r *http.Request) {
	token, err := h.certs.statusList(r.Context(), h.live, h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write([]byte(token))
}

// Certify gives the certificates of the register of now their indexes, and
// revokes those that ended.
func (h *Handler) Certify(ctx context.Context) error {
	_, err := h.certs.current(ctx, h.live, h.now())
	return err
}

// current returns the certificates in force at now.
func (c *certificates) current(ctx context.Context, live *register.Live, now time.Time) (regcert.InForce, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.sync(ctx, live, now)
	return c.inForce, err
}

// sync gives the certificates of the register their indexes, when they are not
// those of before. The caller holds mu, so an old register never comes after a
// new one: that would end the new certificates.
func (c *certificates) sync(ctx context.Context, live *register.Live, now time.Time) error {
	reg := live.Now()
	if c.of == reg && !c.issuer.Changed(c.inForce, reg, now) {
		return nil
	}
	inForce, err := c.issuer.InForce(ctx, reg, c.ledger, now)
	if err != nil {
		return err
	}
	c.of, c.inForce, c.made = reg, inForce, time.Time{}
	return nil
}

func (c *certificates) statusList(ctx context.Context, live *register.Live, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.sync(ctx, live, now); err != nil {
		return "", err
	}
	if now.Sub(c.made) < listLife {
		return c.list, nil
	}
	list, err := statuslist.Sign(c.inForce.StatusList(), c.issuer.ListURI(), c.seal)
	if err != nil {
		return "", err
	}
	c.made, c.list = now, list
	return list, nil
}
