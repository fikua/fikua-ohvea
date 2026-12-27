package issuance

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// ReissueLimit is how long a wallet can have the credential again without a new
// identification. The issuer has no register to ask whether the data changed:
// after this time the person identifies again. The privacy policy of
// ohvea.fikua.com publishes this limit: change both together.
const ReissueLimit = 30 * 24 * time.Hour

// AllowReissue returns a refresh token for holder, a wallet unit. The subject's
// data goes sealed with a key that only the token gives: after the published
// limits this issuer cannot read it without the wallet. The token is empty when
// the record has no data.
func (a *AuthServerRecords) AllowReissue(ctx context.Context, recordID, holder string) (string, error) {
	rec, ok := a.records.FindByID(recordID)
	if !ok || rec.CredentialData == "" || rec.CredentialData == noData {
		return "", nil
	}
	token := session.RandomToken(32)
	sealed, err := seal(token, rec.ID, []byte(rec.CredentialData))
	if err != nil {
		return "", err
	}
	err = a.records.AddGrant(ctx, Grant{
		Hash: sha256.Sum256([]byte(token)), RecordID: rec.ID, Holder: holder, Sealed: sealed, DataUntil: time.Now().Add(ReissueLimit),
	})
	return token, err
}

// Reissue opens a record again for the wallet unit that has its refresh token.
// ok is false for another wallet unit, an unknown token, or one whose data went.
func (a *AuthServerRecords) Reissue(ctx context.Context, token, holder string) (recordID string, ok bool, err error) {
	grant, ok, err := findGrant(ctx, a.records, token, holder)
	if err != nil || !ok || grant.Sealed == nil || !grant.DataUntil.After(time.Now()) {
		return "", false, err
	}
	data, err := open(token, grant.RecordID, grant.Sealed)
	if err != nil {
		return "", false, err
	}
	return grant.RecordID, true, a.records.RestoreData(ctx, grant.RecordID, string(data))
}

// RecordOf is the record of a refresh token of holder, also after its data went.
func (a *AuthServerRecords) RecordOf(ctx context.Context, token, holder string) (recordID string, ok bool, err error) {
	grant, ok, err := findGrant(ctx, a.records, token, holder)
	return grant.RecordID, ok, err
}

func findGrant(ctx context.Context, store WalletStore, token, holder string) (Grant, bool, error) {
	grant, ok, err := store.FindGrant(ctx, sha256.Sum256([]byte(token)))
	if err != nil || !ok || subtle.ConstantTimeCompare([]byte(grant.Holder), []byte(holder)) != 1 {
		return Grant{}, false, err
	}
	return grant, true, nil
}

// sealer is AES-256-GCM with the key of a token. The key has its own label, so
// that the stored hash of the token does not give it.
func sealer(token string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(token), nil, "ohvea issuer: subject data for a reissue", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(token, recordID string, data []byte) ([]byte, error) {
	aead, err := sealer(token)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, data, []byte(recordID)), nil
}

func open(token, recordID string, sealed []byte) ([]byte, error) {
	aead, err := sealer(token)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("issuance: the sealed data is too short")
	}
	return aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(recordID))
}
