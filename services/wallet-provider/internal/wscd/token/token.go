// Package token is a wscd.Device whose keys are made and used inside a PKCS#11
// token: SoftHSM2 here (fikua-docs ADR 0023), a hardware module with another
// library. A private key never leaves it.
//
// It needs cgo, so only the wallet provider's binary imports it.
package token

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/miekg/pkcs11"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

const (
	coordinate = 32 // bytes of a P-256 coordinate
	idSize     = 16
)

// DER of the OID of P-256.
var p256 = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}

// Device is one logged-in token. Its single session does one operation at a
// time.
type Device struct {
	ctx     *pkcs11.Ctx
	mu      sync.Mutex
	session pkcs11.SessionHandle
	// handles are the keys of the token, by unit and identifier. A search in the
	// token reads all of it, so there is only one, at the start.
	handles map[string]map[string]pkcs11.ObjectHandle
}

// Open logs in to the token with that label. A process can open one library
// once.
func Open(library, label, pin string) (*Device, error) {
	ctx := pkcs11.New(library)
	if ctx == nil {
		return nil, fmt.Errorf("wscd: cannot load the PKCS#11 library %s", library)
	}
	if err := ctx.Initialize(); err != nil {
		ctx.Destroy()
		return nil, fmt.Errorf("wscd: start the PKCS#11 library: %w", err)
	}
	session, err := login(ctx, label, pin)
	if err != nil {
		_ = ctx.Finalize()
		ctx.Destroy()
		return nil, err
	}
	d := &Device{ctx: ctx, session: session}
	if err := d.load(); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

func login(ctx *pkcs11.Ctx, label, pin string) (pkcs11.SessionHandle, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("wscd: list the tokens: %w", err)
	}
	var found []uint
	for _, slot := range slots {
		info, err := ctx.GetTokenInfo(slot)
		if err != nil {
			return 0, fmt.Errorf("wscd: read a token: %w", err)
		}
		if info.Label == label {
			found = append(found, slot)
		}
	}
	if len(found) != 1 {
		return 0, fmt.Errorf("wscd: %d tokens with the label %q, want one", len(found), label)
	}
	session, err := ctx.OpenSession(found[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return 0, fmt.Errorf("wscd: open token %q: %w", label, err)
	}
	if err := ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
		return 0, fmt.Errorf("wscd: log in to token %q: %w", label, err)
	}
	return session, nil
}

// Close logs out and ends the library.
func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.ctx.Destroy()
	return errors.Join(d.ctx.CloseSession(d.session), d.ctx.Finalize())
}

// Create implements wscd.Device. What it gives as sealed is the identifier of
// the key in the token: it is of no use without the token.
func (d *Device) Create(owner string) (*ecdsa.PublicKey, []byte, error) {
	id := make([]byte, idSize)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	common := func(more ...*pkcs11.Attribute) []*pkcs11.Attribute {
		return append(more, pkcs11.NewAttribute(pkcs11.CKA_LABEL, owner), pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// The public key is an object of the session: nobody needs it again.
	public, private, err := d.ctx.GenerateKeyPair(d.session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)},
		common(pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
			pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, p256)),
		common(pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
			pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
			pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false)))
	if err != nil {
		return nil, nil, fmt.Errorf("wscd: make a key: %w", err)
	}
	key, err := d.point(public)
	if err != nil {
		return nil, nil, errors.Join(err, d.ctx.DestroyObject(d.session, private))
	}
	d.keep(owner, id, private)
	return key, id, nil
}

func (d *Device) keep(owner string, id []byte, key pkcs11.ObjectHandle) {
	if d.handles[owner] == nil {
		d.handles[owner] = map[string]pkcs11.ObjectHandle{}
	}
	d.handles[owner][string(id)] = key
}

// point reads a public key and forgets it.
func (d *Device) point(public pkcs11.ObjectHandle) (*ecdsa.PublicKey, error) {
	attributes, err := d.ctx.GetAttributeValue(d.session, public, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err := errors.Join(err, d.ctx.DestroyObject(d.session, public)); err != nil {
		return nil, fmt.Errorf("wscd: read a public key: %w", err)
	}
	var point []byte
	if _, err := asn1.Unmarshal(attributes[0].Value, &point); err != nil {
		return nil, fmt.Errorf("wscd: read a public key: %w", err)
	}
	// Checks the length, the format and that the point is on the curve.
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil, fmt.Errorf("wscd: read a public key: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(), X: new(big.Int).SetBytes(point[1 : 1+coordinate]), Y: new(big.Int).SetBytes(point[1+coordinate:]),
	}, nil
}

// Sign implements wscd.Device.
func (d *Device) Sign(owner string, sealed, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, errors.New("wscd: this is not a SHA-256 digest")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	key, ok := d.handles[owner][string(sealed)]
	if !ok {
		return nil, wscd.ErrNoKey
	}
	if err := d.ctx.SignInit(d.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, key); err != nil {
		return nil, fmt.Errorf("wscd: sign: %w", err)
	}
	signature, err := d.ctx.Sign(d.session, digest)
	if err != nil {
		return nil, fmt.Errorf("wscd: sign: %w", err)
	}
	if len(signature) != 2*coordinate {
		return nil, fmt.Errorf("wscd: the signature has %d bytes", len(signature))
	}
	return signature, nil
}

// Destroy implements wscd.Device.
func (d *Device) Destroy(owner string, sealed []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var failed error
	for id, key := range d.handles[owner] {
		if sealed != nil && id != string(sealed) {
			continue
		}
		if err := d.ctx.DestroyObject(d.session, key); err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		delete(d.handles[owner], id)
	}
	if len(d.handles[owner]) == 0 {
		delete(d.handles, owner)
	}
	if failed != nil {
		return fmt.Errorf("wscd: destroy a key: %w", failed)
	}
	return nil
}

// load finds every key of the token.
func (d *Device) load() error {
	d.handles = map[string]map[string]pkcs11.ObjectHandle{}
	if err := d.ctx.FindObjectsInit(d.session, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY)}); err != nil {
		return fmt.Errorf("wscd: search the keys: %w", err)
	}
	var all []pkcs11.ObjectHandle
	var err error
	for {
		var found []pkcs11.ObjectHandle
		if found, _, err = d.ctx.FindObjects(d.session, 100); err != nil || len(found) == 0 {
			break
		}
		all = append(all, found...)
	}
	if err := errors.Join(err, d.ctx.FindObjectsFinal(d.session)); err != nil {
		return fmt.Errorf("wscd: search the keys: %w", err)
	}
	for _, key := range all {
		is, err := d.ctx.GetAttributeValue(d.session, key, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil), pkcs11.NewAttribute(pkcs11.CKA_ID, nil)})
		if err != nil {
			return fmt.Errorf("wscd: read a key: %w", err)
		}
		d.keep(string(is[0].Value), is[1].Value, key)
	}
	return nil
}
