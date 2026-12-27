// Package sdjwt builds SD-JWT VC credentials (dc+sd-jwt), matching the Java
// issuer's SdJwtBuilder byte-for-byte where it matters for wallet
// interoperability (disclosure digest computation, salt/encoding).
package sdjwt

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
)

// Disclosure is one SD-JWT selective-disclosure claim: salt, claim name,
// and value, encoded per SD-JWT §5.1.
type Disclosure struct {
	Salt      string
	ClaimName string
	Value     any
	Encoded   string
}

// NewDisclosure builds a Disclosure for the given claim name/value. Without a
// name it is the disclosure of an element of an array (RFC 9901 §4.2.2).
//
// Byte-level detail that must match the Java issuer for wallet
// interoperability: a 16-byte random salt (base64url, no padding); the
// disclosure array [salt, claimName, value] JSON-encoded compactly (no
// extra whitespace, matching Jackson's default writer); that JSON encoded
// as base64url, no padding.
func NewDisclosure(claimName string, value any) (Disclosure, error) {
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		return Disclosure{}, err
	}
	salt := base64.RawURLEncoding.EncodeToString(saltBytes)

	content := []any{salt, claimName, value}
	if claimName == "" {
		content = []any{salt, value}
	}
	arr, err := json.Marshal(content)
	if err != nil {
		return Disclosure{}, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(arr)

	return Disclosure{Salt: salt, ClaimName: claimName, Value: value, Encoded: encoded}, nil
}

// Digest computes the SD-JWT §5.1.1.3 digest of this disclosure: SHA-256
// over the ASCII bytes of the base64url-encoded disclosure string itself
// (not the raw JSON), base64url-no-padding encoded.
func (d Disclosure) Digest() string {
	hash := sha256.Sum256([]byte(d.Encoded))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// disclosures are the ones made for one credential.
type disclosures []Disclosure

// hide puts the digest of a new disclosure of name and value in the _sd of obj.
func (made *disclosures) hide(obj map[string]any, name string, value any) error {
	value, err := made.nested(value)
	if err != nil {
		return err
	}
	d, err := NewDisclosure(name, value)
	if err != nil {
		return err
	}
	*made = append(*made, d)
	digests, _ := obj["_sd"].([]string)
	obj["_sd"] = append(digests, d.Digest())
	return nil
}

// nested replaces the elements of a list and the members of an object by
// digests, so that each one is disclosed on its own.
func (made *disclosures) nested(value any) (any, error) {
	switch v := value.(type) {
	case []string:
		elements := make([]any, len(v))
		for i, element := range v {
			d, err := NewDisclosure("", element)
			if err != nil {
				return nil, err
			}
			*made = append(*made, d)
			elements[i] = map[string]any{"...": d.Digest()}
		}
		return elements, nil
	case []Member:
		return made.object(v)
	default:
		return value, nil
	}
}

func (made *disclosures) object(members []Member) (map[string]any, error) {
	obj := map[string]any{}
	for _, m := range members {
		if !m.Selective {
			obj[m.Name] = m.Value
		} else if err := made.hide(obj, m.Name, m.Value); err != nil {
			return nil, err
		}
	}
	sortDigests(obj)
	return obj, nil
}

// sortDigests hides the order in which the claims were added, which says which
// digest is of which claim (RFC 9901 §4.2.4.1).
func sortDigests(obj map[string]any) {
	digests, _ := obj["_sd"].([]string)
	slices.Sort(digests)
}
