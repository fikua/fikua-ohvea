package issuance

import (
	"context"
	"errors"
	"log/slog"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oid4vci"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// BatchSize is the largest number of credentials in one answer: one per key of
// the wallet, so that it can use each only once (ARF 3.0 ISSU_36, ISSU_39).
const BatchSize = 10

// ReissueTrigger is how many unused credentials a wallet has left when it asks
// for more.
const ReissueTrigger = 2

// KeyChecker reads a Key Attestation (walletunit.Checker).
type KeyChecker interface {
	CheckKeys(ctx context.Context, ka string) (walletunit.Keys, error)
	// Levels are the levels of protection that it accepts.
	Levels() []string
}

// KeyLevels are the levels of protection of a key that this issuer accepts; nil
// when it takes keys without a KA.
func (s *Service) KeyLevels() []string {
	if s.keyChecker == nil {
		return nil
	}
	return s.keyChecker.Levels()
}

// holderKeys returns the keys that the credentials are bound to, and where the
// wallet provider says whether they are revoked (nil without a KA). With a
// KeyChecker, every key comes from a KA (ARF 3.0 ISSU_17, WUA_11a).
func (s *Service) holderKeys(ctx context.Context, req oid4vci.CredentialRequest, tokenCNonce string) ([]jwk.Key, *walletunit.Status, error) {
	proofs, err := req.KeyProofs()
	if err != nil {
		return nil, nil, err
	}
	var keys []jwk.Key
	var status *walletunit.Status
	var nonce string
	switch {
	case proofs.Attestation != "":
		// The KA alone: its nonce shows that it is new.
		attested, err := s.checkKeys(ctx, proofs.Attestation)
		if err != nil {
			return nil, nil, err
		}
		keys, status, nonce = attested.Keys, attested.Status, attested.Nonce
	default:
		for i, compact := range proofs.JWTs {
			proof, err := oid4vci.ReadProofJWT(compact, s.baseURL)
			if err != nil {
				return nil, nil, err
			}
			if i > 0 && proof.Nonce() != nonce {
				return nil, nil, oauth2.BadRequest(oauth2.InvalidNonce, "The proofs do not have the same nonce")
			}
			nonce = proof.Nonce()
			proven, from, err := s.provenKeys(ctx, proof, len(proofs.JWTs))
			if err != nil {
				return nil, nil, err
			}
			keys, status = append(keys, proven...), from
		}
	}
	if len(keys) > BatchSize {
		return nil, nil, oauth2.BadRequest(oauth2.InvalidCredentialRequest, "Too many keys: see batch_credential_issuance")
	}
	if err := different(keys); err != nil {
		return nil, nil, err
	}
	return keys, status, s.validateNonce(nonce, tokenCNonce)
}

// provenKeys are the keys of a jwt proof: its own one, or those of the KA in its
// header, that one of them signed.
func (s *Service) provenKeys(ctx context.Context, proof oid4vci.ProofJWT, proofs int) ([]jwk.Key, *walletunit.Status, error) {
	if proof.KeyAttestation == "" {
		if s.keyChecker != nil {
			return nil, nil, oauth2.BadRequest(oauth2.InvalidProof, "The proof needs a key_attestation")
		}
		key, err := proof.VerifyWithOwnKey()
		return []jwk.Key{key}, nil, err
	}
	if s.keyChecker == nil {
		key, err := proof.VerifyWithOwnKey()
		return []jwk.Key{key}, nil, err
	}
	if proofs > 1 {
		return nil, nil, oauth2.BadRequest(oauth2.InvalidProof, "One proof with a key_attestation is enough for all its keys")
	}
	attested, err := s.checkKeys(ctx, proof.KeyAttestation)
	if err != nil {
		return nil, nil, err
	}
	// TS3 §2.2.2.1: the first attested key signs the proof.
	return attested.Keys, attested.Status, proof.VerifyWith(attested.Keys[0])
}

func (s *Service) checkKeys(ctx context.Context, ka string) (walletunit.Keys, error) {
	if s.keyChecker == nil {
		return walletunit.Keys{}, oauth2.BadRequest(oauth2.InvalidProof, "proof_type must be jwt")
	}
	keys, err := s.keyChecker.CheckKeys(ctx, ka)
	switch {
	case errors.Is(err, walletunit.ErrUnavailable):
		slog.ErrorContext(ctx, "key attestation not checked", "error.type", "wallet_provider.check", "error.message", err.Error())
		return keys, oauth2.ServiceUnavailable(oauth2.ServerError, "The wallet provider cannot be checked now")
	case err != nil:
		return keys, oauth2.BadRequest(oauth2.InvalidProof, "The key attestation is not accepted: "+err.Error())
	}
	return keys, nil
}

// different refuses the same key twice: its credentials could be linked.
func different(keys []jwk.Key) error {
	seen := map[string]bool{}
	for _, key := range keys {
		thumbprint, err := walletunit.Thumbprint(key)
		if err != nil || seen[thumbprint] {
			return oauth2.BadRequest(oauth2.InvalidProof, "Each proof must be of another key")
		}
		seen[thumbprint] = true
	}
	return nil
}
