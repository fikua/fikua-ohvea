package httpapi

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/sign"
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
	seal   *sign.Seal
	signed *sign.Answers

	mu   sync.Mutex
	of   *register.Register
	made time.Time
	list string
}

// WithCertificates makes h issue registration certificates signed by seal.
func (h *Handler) WithCertificates(seal *sign.Seal) *Handler {
	c := &certificates{issuer: regcert.New(h.baseURL), seal: seal}
	c.signed = sign.NewAnswers(func(payload []byte) ([]byte, error) {
		return seal.SignJAdES(regcert.Type, payload, h.now())
	}, h.now)
	h.certs = c
	return h
}

// registrationCertificate serves the certificate of a service, or of its
// intended use of the query.
func (h *Handler) registrationCertificate(w http.ResponseWriter, r *http.Request) {
	cert, ok := h.certs.issuer.Find(h.live.Now(), r.PathValue("identifier"), r.PathValue("serviceIdentifier"),
		r.URL.Query().Get("intendedUseIdentifier"), h.certs.signed.Start())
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
	token, err := h.certs.statusList(h.live.Now(), h.now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = w.Write([]byte(token))
}

func (c *certificates) statusList(reg *register.Register, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.of == reg && now.Sub(c.made) < listLife {
		return c.list, nil
	}
	raw, err := c.issuer.StatusList(reg, now)
	if err != nil {
		return "", err
	}
	list, err := statuslist.Sign(raw, c.issuer.ListURI(), c.seal)
	if err != nil {
		return "", err
	}
	c.of, c.made, c.list = reg, now, list
	return list, nil
}
