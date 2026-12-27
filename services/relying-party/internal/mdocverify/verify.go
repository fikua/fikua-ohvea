// Package mdocverify verifies ISO 18013-5 mso_mdoc DeviceResponses
// received by the OID4VP Verifier — the inverse of fikua-lab-issuer's
// internal/mdoc, which builds the IssuerSigned half of one. Named apart
// from that package on purpose: the two do opposite things and readers move
// between the repos.
//
// The COSE_Sign1 layout, the CBOR tag-24 wrapping and the ISO 18013-5
// §9.1.2.5 digest rule are reimplemented here rather than shared, for the
// same reason internal/oauth2/dpop.go is duplicated: they track frozen
// specs, and cross-repo version pinning would cost more than the lines do.
// Where the shapes must agree byte-for-byte with what that builder emits,
// they are written to match it.
package mdocverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// validitySkew is the tolerated clock skew on the MSO's validityInfo
// window, matching sdjwtverify's own iat tolerance.
const validitySkew = 5 * time.Minute

// Error is a presentation verification failure, mapped by the Verifier to a
// 4xx rejection (OID4VP 1.0 Final §8.2) rather than a 500 — same contract
// as sdjwtverify.Error.
type Error struct {
	Reason string
}

func (e *Error) Error() string { return e.Reason }

func failf(format string, args ...any) error {
	return &Error{Reason: fmt.Sprintf(format, args...)}
}

// Result is what a verified DeviceResponse says.
type Result struct {
	// Claims are the disclosed element values, by namespace.
	Claims map[string]map[string]any
	// DeviceKey is the key of the holder, which signed the presentation.
	DeviceKey *ecdsa.PublicKey
	// Status is the status of the MSO, with the reference to its status list,
	// or nil when the issuer gave none.
	Status map[string]any
	// ShortLived is true when the issuer signed a validity of 24 hours or less,
	// from validFrom to validUntil (ARF 3.0 VCR_01).
	ShortLived bool
}

// Select returns the elements of the paths ([namespace, element]) by the name
// of the element, and refuses a presentation without one of them.
func (r Result) Select(paths [][]string) (map[string]any, error) {
	selected := make(map[string]any, len(paths))
	for _, path := range paths {
		if len(path) != 2 {
			return nil, failf("the claim %v is not a namespace and an element", path)
		}
		value, ok := r.Claims[path[0]][path[1]]
		if !ok {
			return nil, failf("the requested claim %q is not in the presentation", path[1])
		}
		selected[path[1]] = value
	}
	return selected, nil
}

// Verify checks an OID4VP mso_mdoc DeviceResponse. In order:
//
//  1. DeviceResponse structure: version 1.0, status OK, exactly one
//     Document (HAIP 1.0 §5.3.1: each mdoc in its own DeviceResponse);
//  2. issuerAuth's COSE_Sign1 signature against its x5chain leaf, and that
//     chain's own integrity, then checkIssuer;
//  3. MSO version and digestAlgorithm, and docType agreement across the
//     Document, the MSO, and the docType the DCQL query asked for;
//  4. every disclosed IssuerSignedItem's digest against MSO.valueDigests;
//  5. the MSO validityInfo window;
//  6. deviceSignature over the SessionTranscript reconstructed from this
//     Verifier's own session state — the binding that makes the
//     presentation non-replayable.
//
// vpToken is the base64url DeviceResponse as it arrived. encJWKThumbprint
// is the raw RFC 7638 thumbprint of the response-encryption key for an
// encrypted response, nil otherwise. checkIssuer says whether the issuer
// chain (leaf first) is trusted for the docType asked for; its error refuses
// the presentation.
func Verify(vpToken, expectedDocType, clientID, nonce string, encJWKThumbprint []byte, responseURI string, checkIssuer func(chain []*x509.Certificate) error) (Result, error) {
	document, err := parseSingleDocument(vpToken)
	if err != nil {
		return Result{}, err
	}

	docType, _ := document["docType"].(string)
	issuerSigned, err := requireMap(document, "issuerSigned", "Document missing issuerSigned")
	if err != nil {
		return Result{}, err
	}
	deviceSigned, err := requireMap(document, "deviceSigned", "Document missing deviceSigned")
	if err != nil {
		return Result{}, err
	}

	mso, err := verifyIssuerAuthAndExtractMSO(issuerSigned, checkIssuer)
	if err != nil {
		return Result{}, err
	}
	if err := verifyMSOMeta(mso); err != nil {
		return Result{}, err
	}
	if err := verifyDocType(docType, mso, expectedDocType); err != nil {
		return Result{}, err
	}

	claims, err := verifyDigestsAndCollectClaims(issuerSigned, mso)
	if err != nil {
		return Result{}, err
	}
	validity, err := verifyValidity(mso)
	if err != nil {
		return Result{}, err
	}
	deviceKey, err := deviceKeyFromMSO(mso)
	if err != nil {
		return Result{}, err
	}
	if err := verifyDeviceSignature(deviceSigned, deviceKey, docType, clientID, nonce, encJWKThumbprint, responseURI); err != nil {
		return Result{}, err
	}
	result := Result{Claims: claims, DeviceKey: deviceKey, ShortLived: validity <= 24*time.Hour}
	if _, ok := mso["status"]; ok {
		if result.Status, err = requireMap(mso, "status", "MSO status"); err != nil {
			return Result{}, err
		}
		result.Status, _ = cborToGo(result.Status).(map[string]any)
	}
	return result, nil
}

// parseSingleDocument decodes the base64url DeviceResponse and returns its
// only Document, after the structural checks.
func parseSingleDocument(vpToken string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(vpToken, "="))
	if err != nil {
		return nil, failf("vp_token is not valid base64url: %v", err)
	}
	var deviceResponse map[string]any
	if err := cbor.Unmarshal(raw, &deviceResponse); err != nil {
		return nil, failf("malformed DeviceResponse CBOR: %v", err)
	}

	if version, _ := deviceResponse["version"].(string); version != "1.0" {
		return nil, failf("unsupported DeviceResponse version: %q", version)
	}
	if status, ok := deviceResponse["status"]; ok {
		if code, ok := toInt64(status); !ok || code != 0 {
			return nil, failf("DeviceResponse status is not OK: %v", status)
		}
	}
	documents, ok := deviceResponse["documents"].([]any)
	if !ok || len(documents) != 1 {
		return nil, failf("DeviceResponse has %d documents, want 1", len(documents))
	}
	document, ok := asMap(documents[0])
	if !ok {
		return nil, failf("DeviceResponse document is not a CBOR map")
	}
	return document, nil
}

// verifyIssuerAuthAndExtractMSO verifies issuerAuth's signature and its
// certificate chain, then unwraps the MobileSecurityObject from the
// tag-24-wrapped payload.
func verifyIssuerAuthAndExtractMSO(issuerSigned map[string]any, checkIssuer func(chain []*x509.Certificate) error) (map[string]any, error) {
	rawIssuerAuth, ok := issuerSigned["issuerAuth"]
	if !ok {
		return nil, failf("issuerSigned missing issuerAuth")
	}
	sign1, err := decodeCoseSign1(rawIssuerAuth)
	if err != nil {
		return nil, failf("malformed issuerAuth: %v", err)
	}

	chain, err := coseCertChain(sign1)
	if err != nil {
		return nil, failf("issuerAuth x5chain unreadable: %v", err)
	}
	if len(chain) == 0 {
		return nil, failf("issuerAuth has no x5chain certificate")
	}
	issuerKey, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, failf("issuer certificate public key is %T, not EC", chain[0].PublicKey)
	}

	payload, err := verifyCoseSign1Attached(sign1, issuerKey)
	if err != nil {
		return nil, failf("issuerAuth signature is invalid: %v", err)
	}
	if err := validateCertChain(chain); err != nil {
		return nil, failf("issuer certificate chain invalid: %v", err)
	}
	if err := checkIssuer(chain); err != nil {
		return nil, err
	}

	// payload = #6.24(bstr .cbor MobileSecurityObject)
	var tagged cbor.Tag
	if err := cbor.Unmarshal(payload, &tagged); err != nil {
		return nil, failf("MSO payload is not a tagged CBOR item: %v", err)
	}
	if tagged.Number != tagEncodedCBOR {
		return nil, failf("MSO payload is tag %d, not 24 (MobileSecurityObjectBytes)", tagged.Number)
	}
	inner, ok := tagged.Content.([]byte)
	if !ok {
		return nil, failf("MSO payload tag 24 content is not a byte string")
	}
	var mso map[string]any
	if err := cbor.Unmarshal(inner, &mso); err != nil {
		return nil, failf("malformed MobileSecurityObject: %v", err)
	}
	return mso, nil
}

func verifyMSOMeta(mso map[string]any) error {
	if version, _ := mso["version"].(string); version != "1.0" {
		return failf("unsupported MSO version: %q", version)
	}
	if alg, _ := mso["digestAlgorithm"].(string); alg != "SHA-256" {
		return failf("unsupported MSO digestAlgorithm: %q", alg)
	}
	return nil
}

// verifyDocType requires the Document, the MSO, and the DCQL query to agree
// on the document type — a wallet must not satisfy a PID request with some
// other credential it happens to hold.
func verifyDocType(docType string, mso map[string]any, expectedDocType string) error {
	msoDocType, _ := mso["docType"].(string)
	if docType == "" || docType != msoDocType {
		return failf("Document docType %q does not match MSO docType %q", docType, msoDocType)
	}
	if expectedDocType != "" && expectedDocType != docType {
		return failf("docType %q does not match requested %q", docType, expectedDocType)
	}
	return nil
}

// verifyDigestsAndCollectClaims checks every disclosed IssuerSignedItem
// against the MSO's valueDigests, and collects the element values that
// pass. This is the mdoc counterpart of SD-JWT's _sd check: the issuer
// signed only the MSO, so an element is trustworthy exactly when its digest
// is the one the MSO committed to.
func verifyDigestsAndCollectClaims(issuerSigned, mso map[string]any) (map[string]map[string]any, error) {
	nameSpaces, err := requireMap(issuerSigned, "nameSpaces", "issuerSigned missing nameSpaces")
	if err != nil {
		return nil, err
	}
	valueDigests, err := requireMap(mso, "valueDigests", "MSO missing valueDigests")
	if err != nil {
		return nil, err
	}

	claims := make(map[string]map[string]any, len(nameSpaces))
	for ns, rawItems := range nameSpaces {
		items, ok := rawItems.([]any)
		if !ok {
			return nil, failf("nameSpaces[%s] is not an array", ns)
		}
		nsDigests, ok := valueDigests[ns].(map[any]any)
		if !ok {
			return nil, failf("MSO has no valueDigests for namespace %s", ns)
		}

		claims[ns] = make(map[string]any, len(items))
		for _, rawItem := range items {
			tagged, ok := rawItem.(cbor.Tag)
			if !ok || tagged.Number != tagEncodedCBOR {
				return nil, failf("IssuerSignedItem in namespace %s is not tag 24", ns)
			}
			inner, ok := tagged.Content.([]byte)
			if !ok {
				return nil, failf("IssuerSignedItem tag 24 content is not a byte string")
			}

			// ISO 18013-5 §9.1.2.5: the digest covers the *tagged*
			// IssuerSignedItemBytes (#6.24(bstr .cbor IssuerSignedItem)) —
			// the full encoding as it sits in nameSpaces — not the inner
			// untagged item bytes. Re-encoding the tag here rather than
			// slicing the original buffer is safe because tag 24 wrapping a
			// definite-length byte string has exactly one valid encoding.
			taggedBytes, err := cbor.Marshal(cbor.Tag{Number: tagEncodedCBOR, Content: inner})
			if err != nil {
				return nil, err
			}
			digest := sha256.Sum256(taggedBytes)

			var item map[string]any
			if err := cbor.Unmarshal(inner, &item); err != nil {
				return nil, failf("malformed IssuerSignedItem in namespace %s: %v", ns, err)
			}
			digestID, ok := toInt64(item["digestID"])
			if !ok {
				return nil, failf("IssuerSignedItem in namespace %s has no digestID", ns)
			}
			elementID, _ := item["elementIdentifier"].(string)

			expected, err := lookupDigest(nsDigests, digestID)
			if err != nil {
				return nil, failf("no MSO digest for digestID %d in namespace %s", digestID, ns)
			}
			if !bytesEqual(expected, digest[:]) {
				return nil, failf("digest mismatch for %q (tampered IssuerSignedItem)", elementID)
			}
			if _, repeated := claims[ns][elementID]; repeated || elementID == "" {
				return nil, failf("element %q in namespace %s has no name or comes twice", elementID, ns)
			}
			claims[ns][elementID] = cborToGo(item["elementValue"])
		}
	}
	return claims, nil
}

// lookupDigest finds a digestID's expected digest. The map is keyed by CBOR
// integers, which fxamacker decodes into whichever Go integer type fits, so
// a plain map index on one type would miss.
func lookupDigest(nsDigests map[any]any, digestID int64) ([]byte, error) {
	for k, v := range nsDigests {
		if id, ok := toInt64(k); ok && id == digestID {
			digest, ok := v.([]byte)
			if !ok {
				return nil, fmt.Errorf("digest is not a byte string")
			}
			return digest, nil
		}
	}
	return nil, fmt.Errorf("not found")
}

func verifyValidity(mso map[string]any) (time.Duration, error) {
	validity, err := requireMap(mso, "validityInfo", "MSO missing validityInfo")
	if err != nil {
		return 0, err
	}
	// Both are mandatory (ISO/IEC 18013-5 §9.1.2.4): without them, nothing
	// says that the credential is valid today.
	now := time.Now()
	validFrom, err := parseTdate(validity["validFrom"])
	if err != nil {
		return 0, err
	}
	validUntil, err := parseTdate(validity["validUntil"])
	if err != nil {
		return 0, err
	}
	if validFrom.IsZero() || validUntil.IsZero() {
		return 0, failf("MSO validityInfo has no validFrom or no validUntil")
	}
	if now.Add(validitySkew).Before(validFrom) {
		return 0, failf("credential is not yet valid (validFrom %s)", validFrom.Format(time.RFC3339))
	}
	if now.Add(-validitySkew).After(validUntil) {
		return 0, failf("credential is expired (validUntil %s)", validUntil.Format(time.RFC3339))
	}
	return validUntil.Sub(validFrom), nil
}

// verifyDeviceSignature checks the holder's signature over the
// SessionTranscript this Verifier reconstructs from its own session state.
// Because every input to that transcript (client_id, nonce, encryption-key
// thumbprint, response_uri) is ours and none of it travels in the response,
// a presentation captured from another session — or replayed at another
// Verifier — cannot make this verify.
func verifyDeviceSignature(deviceSigned map[string]any, deviceKey *ecdsa.PublicKey, docType, clientID, nonce string, encJWKThumbprint []byte, responseURI string) error {
	deviceAuth, err := requireMap(deviceSigned, "deviceAuth", "deviceSigned missing deviceAuth")
	if err != nil {
		return err
	}
	rawSignature, ok := deviceAuth["deviceSignature"]
	if !ok {
		if _, hasMac := deviceAuth["deviceMac"]; hasMac {
			return failf("deviceMac is not supported; deviceSignature required")
		}
		return failf("deviceAuth missing deviceSignature")
	}
	sign1, err := decodeCoseSign1(rawSignature)
	if err != nil {
		return failf("malformed deviceSignature: %v", err)
	}

	// DeviceNameSpacesBytes must be the verbatim bytes the wallet signed
	// over, so it is re-marshalled from the decoded tag rather than
	// reconstructed from its contents.
	rawNameSpaces, ok := deviceSigned["nameSpaces"]
	if !ok {
		return failf("deviceSigned missing nameSpaces")
	}
	deviceNameSpacesBytes, err := cbor.Marshal(rawNameSpaces)
	if err != nil {
		return failf("re-encoding deviceSigned nameSpaces: %v", err)
	}

	sessionTranscript, err := openID4VPHandover(clientID, nonce, encJWKThumbprint, responseURI)
	if err != nil {
		return err
	}
	deviceAuthBytes, err := deviceAuthenticationBytes(sessionTranscript, docType, deviceNameSpacesBytes)
	if err != nil {
		return err
	}

	if err := verifyCoseSign1Detached(sign1, deviceAuthBytes, deviceKey); err != nil {
		return failf("deviceSignature does not verify against the reconstructed SessionTranscript: %v", err)
	}
	return nil
}

// deviceKeyFromMSO reads the holder's public key out of the MSO's
// deviceKeyInfo.deviceKey COSE_Key (RFC 9053 §7.1: 1=kty, -1=crv, -2=x,
// -3=y).
func deviceKeyFromMSO(mso map[string]any) (*ecdsa.PublicKey, error) {
	deviceKeyInfo, err := requireMap(mso, "deviceKeyInfo", "MSO missing deviceKeyInfo")
	if err != nil {
		return nil, err
	}
	coseKey, ok := deviceKeyInfo["deviceKey"].(map[any]any)
	if !ok {
		return nil, failf("deviceKeyInfo missing deviceKey")
	}
	kty, _ := toInt64(coseKeyValue(coseKey, 1))
	crv, _ := toInt64(coseKeyValue(coseKey, -1))
	if kty != 2 || crv != 1 {
		return nil, failf("deviceKey is not an EC key of the curve P-256")
	}
	x, okX := coseKeyValue(coseKey, -2).([]byte)
	y, okY := coseKeyValue(coseKey, -3).([]byte)
	if !okX || !okY || len(x) != 32 || len(y) != 32 {
		return nil, failf("deviceKey is missing its x or y coordinate")
	}
	// The uncompressed point (SEC 1 §2.3.3); it must be on the curve.
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	if err != nil {
		return nil, failf("deviceKey is not a valid key: %v", err)
	}
	return key, nil
}

func coseKeyValue(coseKey map[any]any, label int64) any {
	for k, v := range coseKey {
		if n, ok := toInt64(k); ok && n == label {
			return v
		}
	}
	return nil
}

// parseTdate reads an ISO 18013-5 tdate — an RFC 3339 string, normally
// wrapped in CBOR tag 0.
func parseTdate(value any) (time.Time, error) {
	if value == nil {
		return time.Time{}, nil
	}
	if tagged, ok := value.(cbor.Tag); ok {
		value = tagged.Content
	}
	switch v := value.(type) {
	case string:
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return time.Time{}, failf("invalid validityInfo date: %v", err)
		}
		return t, nil
	case time.Time:
		return v, nil
	default:
		return time.Time{}, failf("invalid validityInfo date type %T", value)
	}
}

// cborToGo converts a decoded CBOR element value into a plain JSON-able Go
// value. Tags 0 (date/time) and 1004 (full-date) become their ISO strings,
// so a birth_date reads the same whichever the issuer chose.
func cborToGo(value any) any {
	switch v := value.(type) {
	case nil:
		return nil
	case cbor.Tag:
		if v.Number == 0 || v.Number == 1004 {
			if s, ok := v.Content.(string); ok {
				return s
			}
		}
		return cborToGo(v.Content)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cborToGo(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[fmt.Sprint(k)] = cborToGo(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = cborToGo(item)
		}
		return out
	default:
		return v
	}
}

// decodeCoseSign1 re-encodes an already-decoded CBOR value and decodes it
// into a coseSign1. Going through bytes is what lets the payload and
// unprotected-header members stay as cbor.RawMessage, which the signature
// checks need — decoding straight into `any` would have flattened them.
func decodeCoseSign1(raw any) (coseSign1, error) {
	encoded, err := cbor.Marshal(raw)
	if err != nil {
		return coseSign1{}, err
	}
	var sign1 coseSign1
	if err := cbor.Unmarshal(encoded, &sign1); err != nil {
		return coseSign1{}, err
	}
	return sign1, nil
}

// requireMap fetches a nested CBOR map.
func requireMap(parent map[string]any, key, errMsg string) (map[string]any, error) {
	value, ok := parent[key]
	if !ok {
		return nil, failf("%s", errMsg)
	}
	m, ok := asMap(value)
	if !ok {
		return nil, failf("%s: not a CBOR map (%T)", errMsg, value)
	}
	return m, nil
}

// asMap normalises the two map shapes fxamacker produces: map[string]any at
// the top level, map[any]any nested.
func asMap(value any) (map[string]any, bool) {
	switch m := value.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[fmt.Sprint(k)] = v
		}
		return out, true
	default:
		return nil, false
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
