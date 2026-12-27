package statuslist

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The media types of a list, for the Accept and Content-Type headers (§8.1).
const (
	MediaTypeJWT = "application/statuslist+jwt"
	MediaTypeCWT = "application/statuslist+cwt"
)

type cwtClaims struct {
	Subject    string        `cbor:"2,keyasint"`
	Expiration int64         `cbor:"4,keyasint"`
	IssuedAt   int64         `cbor:"6,keyasint"`
	StatusList cwtStatusList `cbor:"65533,keyasint"`
	TTL        int64         `cbor:"65534,keyasint"`
}

type cwtStatusList struct {
	Bits int    `cbor:"bits"`
	List []byte `cbor:"lst"`
}

// BuildCWT is Build for the credentials in mdoc, whose list is a CWT with one
// bit for each status: 1 is a status that is not VALID (CIR (EU) 2024/2979,
// EAA-6.2.10.1-07, -08 and -12.1).
func BuildCWT(entries map[int64]uint8, size int64, listURI string, key Key) ([]byte, error) {
	raw := make([]byte, (max(size, 0)+7)/8)
	for idx, status := range entries {
		if status != 0 && idx >= 0 && idx < size {
			raw[idx/8] |= 1 << (idx % 8)
		}
	}
	lst, err := compress(raw)
	if err != nil {
		return nil, fmt.Errorf("statuslist: compressing bitstring: %w", err)
	}
	now := time.Now()
	payload, err := cbor.Marshal(cwtClaims{
		Subject: listURI, IssuedAt: now.Unix(), Expiration: now.Add(validitySeconds * time.Second).Unix(), TTL: ttlSeconds,
		StatusList: cwtStatusList{Bits: 1, List: lst},
	})
	if err != nil {
		return nil, fmt.Errorf("statuslist: building claims: %w", err)
	}
	return signCWT(payload, key.X5CChain(), key.Signer())
}

// signCWT makes the COSE_Sign1 (RFC 9052 §4.2), with ES256 and the certificates
// in the protected header.
func signCWT(payload []byte, chain [][]byte, signer crypto.Signer) ([]byte, error) {
	headers := map[int]any{1: -7, 16: MediaTypeCWT}
	switch len(chain) {
	case 0: // a development key
	case 1:
		headers[33] = chain[0]
	default:
		headers[33] = chain
	}
	protected, err := cbor.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("statuslist: building headers: %w", err)
	}
	toSign, err := cbor.Marshal([]any{"Signature1", protected, []byte{}, payload})
	if err != nil {
		return nil, fmt.Errorf("statuslist: signing: %w", err)
	}
	digest := sha256.Sum256(toSign)
	der, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("statuslist: signing: %w", err)
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return nil, fmt.Errorf("statuslist: signing: %w", err)
	}
	signature := make([]byte, 64)
	rs.R.FillBytes(signature[:32])
	rs.S.FillBytes(signature[32:])
	return cbor.Marshal(cbor.Tag{Number: 18, Content: []any{protected, map[int]any{}, payload, signature}})
}
