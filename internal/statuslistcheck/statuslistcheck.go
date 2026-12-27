// Package statuslistcheck fetches and reads an IETF Token Status List
// token (draft-ietf-oauth-status-list-21) to answer one question: what
// status does entry idx carry. This is the Verifier-side counterpart of
// fikua-lab-issuer's internal/statuslist, which builds and signs these
// tokens — named differently (not just "statuslist") since importing a
// package across repos isn't how this project shares code (see
// internal/oauth2/dpop.go's doc comment for the established rationale);
// this is a from-scratch, read-only reimplementation of just the wire
// format, not a port of the issuer's build-side logic.
package statuslistcheck

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// Status values, per draft-ietf-oauth-status-list-21 §7.1. Only the ones
// this Verifier's own issuer actually emits are named; any other value
// still round-trips through Status correctly, just unnamed.
const (
	StatusValid     uint8 = 0
	StatusInvalid   uint8 = 1
	StatusSuspended uint8 = 2
)

// tokenType is the JOSE typ of a Status List Token
// (draft-ietf-oauth-status-list-21 §5.1).
const tokenType = "statuslist+jwt"

// clockSkew is the tolerated clock skew on iat and exp, the same as
// sdjwtverify's on the credential.
const clockSkew = 5 * time.Minute

// SignerCheck says whether the certificate chain (leaf first) that signed a
// status list may speak for the credential's issuer.
type SignerCheck func(chain []*x509.Certificate) error

// Fetch retrieves a Token Status List token from uri, validates it
// (draft-ietf-oauth-status-list-21 §8.3) and returns the status of entry
// idx. The signature must verify with the leaf of the token's own x5c, and
// trusted must accept that chain.
//
// uri comes from a presentation that may not be accepted, so the download
// is restricted: see newHTTPClient for where it can go, and
// maxResponseBytes and maxListBytes for how much it can read.
//
// A list is kept for its ttl, MaxAge at most, and each use asks trusted
// again: the next credential may be of another issuer.
func Fetch(ctx context.Context, uri string, idx int64, trusted SignerCheck) (uint8, error) {
	return lists.status(ctx, httpClient, uri, idx, trusted, time.Now())
}

// form of a list: what to ask for, and how to verify and read the answer.
type form struct {
	accept string
	read   func(body []byte, uri string, now time.Time, trusted SignerCheck) (statusList, error)
}

var jwtStatus = form{accept: "application/statuslist+jwt", read: readStatusJWT}

// statusList is the content of a verified list: the status of each index, or
// the identifiers that are revoked.
type statusList struct {
	bits    int64
	raw     []byte
	revoked map[string]bool
	chain   []*x509.Certificate // the signer, leaf first
	until   time.Time           // when it cannot be used any more
}

func download(ctx context.Context, client *http.Client, f form, uri string, trusted SignerCheck, now time.Time) (statusList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: building request for %s: %w", uri, err)
	}
	if err := checkURI(req.URL); err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: fetching %s: %w", uri, err)
	}
	req.Header.Set("Accept", f.accept)

	resp, err := client.Do(req)
	if errors.Is(err, errAddressNotPublic) {
		// Without the dialer's own text, which has the resolved address:
		// this error is part of the answer to the wallet.
		err = errAddressNotPublic
	}
	if err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: fetching %s: %w", uri, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusList{}, fmt.Errorf("statuslistcheck: fetching %s: unexpected status %d", uri, resp.StatusCode)
	}
	body, err := readLimited(resp.Body, maxResponseBytes)
	if err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: reading %s: %w", uri, err)
	}

	return f.read(body, uri, now, trusted)
}

func readStatusJWT(body []byte, uri string, now time.Time, trusted SignerCheck) (statusList, error) {
	claims, chain, err := verifyToken(body, uri, now, trusted)
	if err != nil {
		return statusList{}, err
	}
	raw, err := decompressLST(claims.StatusList.List)
	if err != nil {
		return statusList{}, err
	}
	return statusList{bits: int64(claims.StatusList.Bits), raw: raw, chain: chain, until: claims.usableUntil(now)}, nil
}

// tokenClaims are the claims of a Status List Token (§5.1).
type tokenClaims struct {
	Subject    string   `json:"sub"`
	IssuedAt   *float64 `json:"iat"`
	Expiration *float64 `json:"exp"`
	TTL        *float64 `json:"ttl"`
	StatusList *struct {
		Bits int    `json:"bits"`
		List string `json:"lst"`
	} `json:"status_list"`
}

// check the claims that a JWT and a CWT have, of a list that was asked for at uri.
func (c tokenClaims) check(uri string, now time.Time) error {
	if c.Subject != uri {
		return fmt.Errorf("statuslistcheck: status list token sub is %q, not %q", c.Subject, uri)
	}
	seconds := func(t time.Time) float64 { return float64(t.Unix()) }
	if c.IssuedAt == nil || *c.IssuedAt > seconds(now.Add(clockSkew)) {
		return errors.New("statuslistcheck: status list token iat is missing or in the future")
	}
	if c.Expiration != nil && *c.Expiration <= seconds(now.Add(-clockSkew)) {
		return errors.New("statuslistcheck: the status list token is expired")
	}
	return nil
}

// usableUntil is when a list that was read now must be read again: the
// earliest of its ttl, MaxAge and its expiry.
func (c tokenClaims) usableUntil(now time.Time) time.Time {
	age := MaxAge
	if c.TTL != nil && *c.TTL < age.Seconds() {
		age = time.Duration(max(*c.TTL, 0) * float64(time.Second))
	}
	until := now.Add(age)
	if c.Expiration != nil && *c.Expiration < float64(until.Unix()) {
		until = time.Unix(int64(*c.Expiration), 0)
	}
	return until
}

// verifyToken checks the signature, the type, the signer and the claims of a
// Status List Token that was asked for at uri, and returns its signer too.
func verifyToken(token []byte, uri string, now time.Time, trusted SignerCheck) (tokenClaims, []*x509.Certificate, error) {
	token = bytes.TrimSpace(token)
	msg, err := jws.Parse(token)
	if err != nil {
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: parsing status list token: %w", err)
	}
	if len(msg.Signatures()) != 1 {
		return tokenClaims{}, nil, errors.New("statuslistcheck: the status list token must have one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != tokenType {
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: status list token typ is %q, not %q", typ, tokenType)
	}
	chain, err := certificates(headers)
	if err != nil {
		return tokenClaims{}, nil, err
	}
	key, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: the key of the status list signer is %T, not EC", chain[0].PublicKey)
	}
	payload, err := jws.Verify(token, jws.WithKey(jwa.ES256(), key))
	if err != nil {
		return tokenClaims{}, nil, errors.New("statuslistcheck: the signature of the status list token is invalid")
	}
	if err := trusted(chain); err != nil {
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: %w", err)
	}

	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: parsing status list token claims: %w", err)
	}
	if err := claims.check(uri, now); err != nil {
		return tokenClaims{}, nil, err
	}
	if claims.StatusList == nil || claims.StatusList.List == "" {
		return tokenClaims{}, nil, errors.New("statuslistcheck: status list token has no status_list with a lst")
	}
	switch claims.StatusList.Bits {
	case 1, 2, 4, 8:
	default:
		return tokenClaims{}, nil, fmt.Errorf("statuslistcheck: status_list bits is %d, not 1, 2, 4 or 8", claims.StatusList.Bits)
	}
	return claims, chain, nil
}

// certificates returns the x5c of a token, leaf first, never empty.
func certificates(headers jws.Headers) ([]*x509.Certificate, error) {
	encoded, ok := headers.X509CertChain()
	if !ok || encoded.Len() == 0 {
		return nil, errors.New("statuslistcheck: status list token has no x5c certificate")
	}
	chain := make([]*x509.Certificate, 0, encoded.Len())
	for i := range encoded.Len() {
		b64, _ := encoded.Get(i)
		der, err := base64.StdEncoding.DecodeString(string(b64))
		if err != nil {
			return nil, fmt.Errorf("statuslistcheck: x5c certificate %d is not valid base64: %w", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("statuslistcheck: x5c certificate %d is not valid: %w", i, err)
		}
		chain = append(chain, cert)
	}
	return chain, nil
}

// at returns the status bits at idx.
func (l statusList) at(idx int64) (uint8, error) {
	bits, raw := l.bits, l.raw
	entriesPerByte := 8 / bits
	if idx < 0 || idx >= int64(len(raw))*entriesPerByte {
		return 0, errOutOfRange
	}
	mask := uint8((1 << bits) - 1)
	return (raw[idx/entriesPerByte] >> ((idx % entriesPerByte) * bits)) & mask, nil
}

// decompressLST reverses fikua-lab-issuer/internal/statuslist.
// compressAndEncode: base64url-decode, then inflate the ZLIB/RFC1950
// stream (draft-ietf-oauth-status-list-21 §4.1 — not bare DEFLATE).
func decompressLST(lst string) ([]byte, error) {
	compressed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(lst))
	if err != nil {
		return nil, fmt.Errorf("statuslistcheck: lst is not valid base64url: %w", err)
	}
	r, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("statuslistcheck: lst is not a valid zlib stream: %w", err)
	}
	defer r.Close()
	raw, err := readLimited(r, maxListBytes)
	if err != nil {
		return nil, fmt.Errorf("statuslistcheck: inflating lst: %w", err)
	}
	return raw, nil
}

// StatusListRef is the {status_list: {idx, uri}} shape a presented
// credential's own "status" claim carries (draft-ietf-oauth-status-list-21
// §6.2), as decoded straight off the wire (json.Unmarshal into a
// map[string]any leaves idx as float64, and CBOR as uint64 — ParseRef's job).
type StatusListRef struct {
	Idx int64
	URI string
}

// ParseRef reads a StatusListRef out of the raw "status" claim map
// sdjwtverify.VerifyWithStatus returns. ok is false when status is nil or
// malformed — the caller decides whether "this credential carries no
// status claim" is acceptable (see Fetch's doc comment).
func ParseRef(status map[string]any) (ref StatusListRef, ok bool) {
	inner, ok := status["status_list"].(map[string]any)
	if !ok {
		return StatusListRef{}, false
	}
	var idx int64
	switch n := inner["idx"].(type) {
	case float64: // JSON
		if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return StatusListRef{}, false
		}
		idx = int64(n)
	case uint64: // CBOR
		if n > math.MaxInt64 {
			return StatusListRef{}, false
		}
		idx = int64(n)
	default:
		return StatusListRef{}, false
	}
	uri, ok := inner["uri"].(string)
	if !ok || uri == "" {
		return StatusListRef{}, false
	}
	return StatusListRef{Idx: idx, URI: uri}, true
}

// statusName renders a status byte the way this package's own constants
// name it, falling back to the raw number — used only for error/log
// messages, never for a status comparison (compare the byte itself).
func statusName(status uint8) string {
	switch status {
	case StatusValid:
		return "VALID"
	case StatusInvalid:
		return "INVALID"
	case StatusSuspended:
		return "SUSPENDED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", status)
	}
}

// CheckValid fetches the Status List Token ref points at and requires the
// entry read StatusValid — the one call a Verifier needs to satisfy HAIP
// §7 point 2.2.2.2 ("the Verifier did not fetch the Token Status List...
// so it cannot have checked the credential's revocation status"). Any
// non-VALID status is reported by name, not just its numeric value, so a
// rejected presentation's error is legible without cross-referencing the
// spec.
func CheckValid(ctx context.Context, ref StatusListRef, trusted SignerCheck) error {
	status, err := Fetch(ctx, ref.URI, ref.Idx, trusted)
	return requireValid(ctx, ref, status, err)
}

// CheckValidNow is CheckValid that always reads the list again. The OIDF
// conformance suite wants to see the read in each of its tests (HAIP §7).
func CheckValidNow(ctx context.Context, ref StatusListRef, trusted SignerCheck) error {
	status, err := new(cache).status(ctx, httpClient, ref.URI, ref.Idx, trusted, time.Now())
	return requireValid(ctx, ref, status, err)
}

// requireValid returns what the wallet and the client may know. The entry is
// unique to the credential: it is in no error and in no log.
func requireValid(ctx context.Context, ref StatusListRef, status uint8, err error) error {
	if errors.Is(err, errOutOfRange) {
		return errOutOfRange
	}
	if err != nil {
		slog.WarnContext(ctx, "the status list cannot be read", "error.type", "status_list_unavailable", "url.full", ref.URI, "error.message", err.Error())
		return errors.New("statuslistcheck: the status list of the credential cannot be checked")
	}
	if status != StatusValid {
		return fmt.Errorf("statuslistcheck: credential status is %s, not VALID", statusName(status))
	}
	return nil
}
