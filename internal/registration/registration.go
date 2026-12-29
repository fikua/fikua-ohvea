// Package registration gets the registration certificates (WRPRC, ETSI TS 119
// 475) of a service from the registrar, and says what ETSI TS 119 472-2 and
// 472-3 send of them to a wallet: the certificate and the data of the register.
package registration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxCertificate = 256 << 10
	// refreshAfter is the age of a certificate that is asked for again: a
	// change in the register makes a new one.
	refreshAfter = time.Hour
	retryAfter   = time.Minute
)

// Text is a text in one language, as a registration certificate has it (TS 119
// 475 §5.2).
type Text struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// DatasetText is the same text in a registrar_dataset, where the member has
// another name (MultiLangString, TS 119 475 §B.2.6).
type DatasetText struct {
	Lang    string `json:"lang"`
	Content string `json:"content"`
}

// Dataset converts texts of a certificate for a registrar_dataset.
func Dataset(texts []Text) []DatasetText {
	out := make([]DatasetText, len(texts))
	for i, t := range texts {
		out[i] = DatasetText{Lang: t.Lang, Content: t.Value}
	}
	return out
}

// Credential is what a service issues or asks for.
type Credential struct {
	Format string `json:"format"`
	Meta   struct {
		VCTValues    []string `json:"vct_values,omitempty"`
		DoctypeValue string   `json:"doctype_value,omitempty"`
	} `json:"meta"`
	Claim []struct {
		Path []any `json:"path"`
	} `json:"claim,omitempty"`
}

// Types are the credential types of c: its vct values, or its doctype.
func (c Credential) Types() []string {
	if c.Meta.DoctypeValue != "" {
		return []string{c.Meta.DoctypeValue}
	}
	return c.Meta.VCTValues
}

// Certificate is a registration certificate, and what this project reads of it.
type Certificate struct {
	// Raw is the signed certificate.
	Raw string `json:"-"`

	Name         string       `json:"name"`
	Subject      string       `json:"sub"`
	RegistryURI  string       `json:"registry_uri"`
	Descriptions [][]Text     `json:"srv_description"`
	Privacy      string       `json:"privacy_policy"`
	Support      string       `json:"support_uri"`
	Provides     []Credential `json:"provides_attestations"`
	Purpose      []Text       `json:"purpose"`
	Credentials  []Credential `json:"credentials"`
	IntendedUse  string       `json:"intended_use_id"`
	ExpiresAt    int64        `json:"exp"`
}

// Description is the text of the service.
func (c Certificate) Description() []Text {
	if len(c.Descriptions) == 0 {
		return []Text{}
	}
	return c.Descriptions[0]
}

// Encoded is the certificate as the "data" of a "registration_cert" element.
func (c Certificate) Encoded() string { return base64.RawURLEncoding.EncodeToString([]byte(c.Raw)) }

// Source is the certificate of one service, or of one intended use of it.
type Source struct {
	client *http.Client
	url    string
	now    func() time.Time

	mu   sync.Mutex
	cert Certificate
	ok   bool
	next time.Time
	err  error
}

// NewSource builds a Source. use is empty for a service that issues.
func NewSource(client *http.Client, registrar, identifier, service, use string) *Source {
	u := strings.TrimRight(registrar, "/") + "/wrp/" + url.PathEscape(identifier) + "/services/" + url.PathEscape(service) + "/registration-certificate"
	if use != "" {
		u += "?" + url.Values{"intendedUseIdentifier": {use}}.Encode()
	}
	return &Source{client: client, url: u, now: time.Now}
}

// Get returns the certificate. When the registrar does not answer, the last one
// is good until it expires. A registrar that says that there is none is obeyed
// at once: the service, or the use, is not registered any more.
func (s *Source) Get(ctx context.Context) (Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !now.Before(s.next) {
		cert, err := s.fetch(ctx)
		switch {
		case err == nil:
			s.cert, s.ok, s.err, s.next = cert, true, nil, now.Add(refreshAfter)
		case errors.Is(err, ErrNotRegistered):
			s.ok, s.err, s.next = false, err, now.Add(retryAfter)
		default:
			s.err = err
			if ctx.Err() == nil {
				s.next = now.Add(retryAfter)
			}
		}
	}
	if s.ok && now.Unix() < s.cert.ExpiresAt {
		return s.cert, nil
	}
	if s.err == nil {
		return Certificate{}, errors.New("registration: the certificate expired")
	}
	return Certificate{}, s.err
}

// ErrNotRegistered is the answer for a service or a use that is not in force in
// the register.
var ErrNotRegistered = errors.New("registration: not registered")

func (s *Source) fetch(ctx context.Context) (Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return Certificate{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Certificate{}, fmt.Errorf("registration: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Certificate{}, ErrNotRegistered
	}
	if resp.StatusCode != http.StatusOK {
		return Certificate{}, fmt.Errorf("registration: the registrar answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCertificate))
	if err != nil {
		return Certificate{}, fmt.Errorf("registration: %w", err)
	}
	return parse(strings.TrimSpace(string(body)))
}

// parse reads a certificate without its signature: it comes from the registrar
// by TLS, and who relies on it, the wallet, checks it.
func parse(raw string) (Certificate, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Certificate{}, errors.New("registration: the certificate is not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Certificate{}, fmt.Errorf("registration: %w", err)
	}
	cert := Certificate{Raw: raw}
	if err := json.Unmarshal(payload, &cert); err != nil {
		return Certificate{}, fmt.Errorf("registration: %w", err)
	}
	return cert, nil
}
