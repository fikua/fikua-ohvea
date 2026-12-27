// Package passkeytest is a passkey made of software, for the tests: it answers
// the WebAuthn ceremonies as a browser does.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"

	"github.com/fxamacker/cbor/v2"
)

// Passkey is one credential for one origin.
type Passkey struct {
	Origin, RPID string
	// NoVerification answers without having verified the person.
	NoVerification bool

	id     []byte
	handle []byte
	key    *ecdsa.PrivateKey
	count  uint32
}

// New returns a passkey with no credential yet.
func New(origin, rpID string) *Passkey { return &Passkey{Origin: origin, RPID: rpID} }

type options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *Passkey) clientData(typ, challenge string) []byte {
	raw, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": p.Origin, "crossOrigin": false})
	return raw
}

func (p *Passkey) authData(extra byte) []byte {
	rp := sha256.Sum256([]byte(p.RPID))
	flags := byte(0x01) | extra // user present
	if !p.NoVerification {
		flags |= 0x04
	}
	p.count++
	return binary.BigEndian.AppendUint32(append(rp[:], flags), p.count)
}

// Create answers navigator.credentials.create.
func (p *Passkey) Create(ceremonyOptions json.RawMessage) json.RawMessage {
	var o options
	if err := json.Unmarshal(ceremonyOptions, &o); err != nil {
		panic(err)
	}
	p.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.id = make([]byte, 16)
	_, _ = rand.Read(p.id)
	p.handle, _ = base64.RawURLEncoding.DecodeString(o.PublicKey.User.ID)
	x, y := make([]byte, 32), make([]byte, 32)
	p.key.X.FillBytes(x)
	p.key.Y.FillBytes(y)
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	auth := p.authData(0x40)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(p.id)))
	auth = append(append(auth, p.id...), cose...)
	attestation, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	return p.answer(map[string]any{
		"clientDataJSON": b64(p.clientData("webauthn.create", o.PublicKey.Challenge)), "attestationObject": b64(attestation),
	})
}

// Get answers navigator.credentials.get.
func (p *Passkey) Get(ceremonyOptions json.RawMessage) json.RawMessage {
	var o options
	if err := json.Unmarshal(ceremonyOptions, &o); err != nil {
		panic(err)
	}
	client, auth := p.clientData("webauthn.get", o.PublicKey.Challenge), p.authData(0)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, auth...), hash[:]...))
	signature, _ := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	return p.answer(map[string]any{
		"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(signature), "userHandle": b64(p.handle),
	})
}

func (p *Passkey) answer(response map[string]any) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"id": b64(p.id), "rawId": b64(p.id), "type": "public-key", "response": response, "clientExtensionResults": map[string]any{},
	})
	return raw
}
