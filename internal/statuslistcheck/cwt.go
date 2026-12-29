package statuslistcheck

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/sha256" // the hashes of algorithms
	_ "crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The lists of the credentials in mdoc are CWT (CIR (EU) 2024/2979,
// EAA-6.2.10.1-07 to -10): a status list, or a list of the revoked identifiers.
const (
	typeStatusCWT      = "application/statuslist+cwt"
	typeIdentifiersCWT = "application/identifierlist+cwt"
)

var (
	cwtStatus      = form{accept: typeStatusCWT, read: readStatusCWT}
	cwtIdentifiers = form{accept: typeIdentifiersCWT, read: readIdentifiersCWT}
)

// algorithms of a list, by COSE number (EAA-6.2.10.1-08). The three with a
// brainpool curve are not here: crypto/x509 cannot read their certificates, so
// a credential with such a list is refused.
var algorithms = map[int64]struct {
	curve elliptic.Curve
	hash  crypto.Hash
}{
	-7:  {elliptic.P256(), crypto.SHA256},
	-35: {elliptic.P384(), crypto.SHA384},
	-36: {elliptic.P521(), crypto.SHA512},
}

var strictCBOR = func() cbor.DecMode {
	mode, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// CheckMdoc requires that the status of an MSO says that the credential is not
// revoked. status has to name a list; both, if it names two. again reads it
// also when there is a copy.
//
// trusted gives who can sign a list, from the certificate that the MSO has for
// that list (EAA-6.2.10.1-06). It is nil when the MSO has none.
func CheckMdoc(ctx context.Context, status map[string]any, again bool, trusted ListSigner) error {
	copies := &lists
	if again {
		copies = new(cache)
	}
	return checkMdoc(ctx, copies, httpClient, status, trusted)
}

// ListSigner says who can sign a list, from the certificate of the MSO for it.
type ListSigner func(certificate *x509.Certificate) SignerCheck

// of reads the certificate of one mechanism of the status.
func (l ListSigner) of(mechanism any) (SignerCheck, error) {
	info, _ := mechanism.(map[string]any)
	value, ok := info["certificate"]
	if !ok {
		return l(nil), nil
	}
	der, _ := value.([]byte)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("statuslistcheck: the certificate for the list in the credential is not valid")
	}
	return l(certificate), nil
}

func checkMdoc(ctx context.Context, copies *cache, client *http.Client, status map[string]any, signer ListSigner) error {
	_, inStatusList := status["status_list"]
	_, inIdentifiers := status["identifier_list"]
	if !inStatusList && !inIdentifiers {
		return errors.New("statuslistcheck: the status of the credential names no status_list and no identifier_list")
	}
	if inStatusList {
		ref, ok := ParseRef(status)
		if !ok {
			return errors.New("statuslistcheck: the status of the credential has no valid status_list")
		}
		trusted, err := signer.of(status["status_list"])
		if err != nil {
			return err
		}
		value, err := copies.look(ctx, client, cwtStatus, ref.URI, trusted, time.Now(), func(l statusList) (uint8, error) { return l.at(ref.Idx) })
		if err := requireValid(ctx, ref, value, err); err != nil {
			return err
		}
	}
	if inIdentifiers {
		list, _ := status["identifier_list"].(map[string]any)
		id, _ := list["id"].([]byte)
		uri, _ := list["uri"].(string)
		if len(id) == 0 || uri == "" {
			return errors.New("statuslistcheck: the status of the credential has no valid identifier_list")
		}
		trusted, err := signer.of(list)
		if err != nil {
			return err
		}
		value, err := copies.look(ctx, client, cwtIdentifiers, uri, trusted, time.Now(), func(l statusList) (uint8, error) {
			if l.revoked[string(id)] {
				return StatusInvalid, nil
			}
			return StatusValid, nil
		})
		return requireValid(ctx, StatusListRef{URI: uri}, value, err)
	}
	return nil
}

type coseSign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected cbor.RawMessage
	Payload     []byte
	Signature   []byte
}

type cwtHeaders struct {
	Algorithm int64           `cbor:"1,keyasint"`
	Type      any             `cbor:"16,keyasint"`
	Chain     cbor.RawMessage `cbor:"33,keyasint"`
}

type cwtClaims struct {
	Subject    string   `cbor:"2,keyasint"`
	Expiration *float64 `cbor:"4,keyasint"`
	IssuedAt   *float64 `cbor:"6,keyasint"`
	TTL        *float64 `cbor:"65534,keyasint"`
	StatusList *struct {
		Bits int64  `cbor:"bits"`
		List []byte `cbor:"lst"`
	} `cbor:"65533,keyasint"`
	IdentifierList *struct {
		Identifiers map[cbor.ByteString]cbor.RawMessage `cbor:"identifiers"`
	} `cbor:"65530,keyasint"`
}

func readStatusCWT(body []byte, uri string, now time.Time, trusted SignerCheck) (statusList, error) {
	claims, list, err := verifyCWT(body, typeStatusCWT, uri, now, trusted)
	if err != nil {
		return statusList{}, err
	}
	if claims.StatusList == nil || claims.StatusList.Bits != 1 {
		return statusList{}, errors.New("statuslistcheck: the CWT has no status list of 1 bit")
	}
	r, err := zlib.NewReader(bytes.NewReader(claims.StatusList.List))
	if err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: lst is not a valid zlib stream: %w", err)
	}
	defer func() { _ = r.Close() }()
	list.bits = 1
	if list.raw, err = readLimited(r, maxListBytes); err != nil {
		return statusList{}, fmt.Errorf("statuslistcheck: inflating lst: %w", err)
	}
	return list, nil
}

func readIdentifiersCWT(body []byte, uri string, now time.Time, trusted SignerCheck) (statusList, error) {
	claims, list, err := verifyCWT(body, typeIdentifiersCWT, uri, now, trusted)
	if err != nil {
		return statusList{}, err
	}
	if claims.StatusList != nil || claims.IdentifierList == nil || claims.IdentifierList.Identifiers == nil {
		return statusList{}, errors.New("statuslistcheck: the CWT is not an identifier list")
	}
	list.revoked = make(map[string]bool, len(claims.IdentifierList.Identifiers))
	for id := range claims.IdentifierList.Identifiers {
		list.revoked[string(id)] = true
	}
	return list, nil
}

// verifyCWT is verifyToken for a CWT, with the signer and the time of the list.
func verifyCWT(body []byte, typ, uri string, now time.Time, trusted SignerCheck) (cwtClaims, statusList, error) {
	fail := func(format string, args ...any) (cwtClaims, statusList, error) {
		return cwtClaims{}, statusList{}, fmt.Errorf("statuslistcheck: "+format, args...)
	}
	var sign1 coseSign1
	var tagged cbor.RawTag
	if strictCBOR.Unmarshal(body, &tagged) == nil && tagged.Number == 18 {
		body = tagged.Content
	}
	if err := strictCBOR.Unmarshal(body, &sign1); err != nil {
		return fail("the list is not a COSE_Sign1")
	}
	var headers cwtHeaders
	if err := strictCBOR.Unmarshal(sign1.Protected, &headers); err != nil {
		return fail("the protected header of the list is not valid")
	}
	algorithm, ok := algorithms[headers.Algorithm]
	if !ok {
		return fail("the algorithm of the list is %d, not ES256, ES384 or ES512", headers.Algorithm)
	}
	if headers.Type != typ {
		return fail("the type of the list is %v, not %s", headers.Type, typ)
	}
	chain, err := cwtChain(headers.Chain)
	if err != nil {
		return fail("the list has no valid x5chain")
	}
	key, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	size := (algorithm.curve.Params().BitSize + 7) / 8
	if !ok || key.Curve != algorithm.curve || len(sign1.Signature) != 2*size {
		return fail("the signature of the list is invalid")
	}
	signed, err := cbor.Marshal([]any{"Signature1", sign1.Protected, []byte{}, sign1.Payload})
	if err != nil {
		return fail("the signature of the list is invalid")
	}
	digest := algorithm.hash.New()
	digest.Write(signed)
	r, s := new(big.Int).SetBytes(sign1.Signature[:size]), new(big.Int).SetBytes(sign1.Signature[size:])
	if !ecdsa.Verify(key, digest.Sum(nil), r, s) {
		return fail("the signature of the list is invalid")
	}
	if err := trusted(chain); err != nil {
		return fail("%w", err)
	}

	var claims cwtClaims
	if err := strictCBOR.Unmarshal(sign1.Payload, &claims); err != nil {
		return fail("the claims of the list are not valid")
	}
	if claims.Expiration == nil {
		return fail("the list has no exp")
	}
	common := tokenClaims{Subject: claims.Subject, IssuedAt: claims.IssuedAt, Expiration: claims.Expiration, TTL: claims.TTL}
	if err := common.check(uri, now); err != nil {
		return cwtClaims{}, statusList{}, err
	}
	return claims, statusList{chain: chain, until: common.usableUntil(now)}, nil
}

// cwtChain reads an x5chain: one certificate or an array, leaf first.
func cwtChain(raw cbor.RawMessage) ([]*x509.Certificate, error) {
	var ders [][]byte
	var one []byte
	if cbor.Unmarshal(raw, &one) == nil {
		ders = [][]byte{one}
	} else if err := cbor.Unmarshal(raw, &ders); err != nil {
		return nil, err
	}
	if len(ders) == 0 {
		return nil, errors.New("empty")
	}
	chain := make([]*x509.Certificate, len(ders))
	for i, der := range ders {
		var err error
		if chain[i], err = x509.ParseCertificate(der); err != nil {
			return nil, err
		}
	}
	return chain, nil
}
