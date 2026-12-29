// Package walletprovider is the wallet provider of Fikua Ohvea: it opens the
// account of each wallet unit, keeps its credential keys (internal/wscd), signs
// its Wallet Instance Attestations (WIA) and Key Attestations (KA) as TS3 says,
// and revokes it.
package walletprovider

import (
	"context"
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/units"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

// Types of the attestations (OpenID4VCI 1.0, Appendices E and D.1).
const (
	WIAType = "oauth-client-attestation+jwt"
	KAType  = "key-attestation+jwt"
)

const (
	// wiaLife: the wallet uses a WIA once, right after it gets it. TS3 §2.2.1.1
	// asks for less than 24 hours.
	wiaLife = time.Hour
	kaLife  = 10 * time.Minute

	// The status of a WIA and a KA is kept at least 31 days (TS3 §2.4.2). The
	// issuer can ask for more, up to maxStatusPeriod.
	minStatusPeriod = 32 * 24 * time.Hour
	maxStatusPeriod = 800 * 24 * time.Hour

	// listSize is the number of entries of each status list. TS3 §2.5.1 asks
	// for 10,000 or more.
	listSize = 1 << 20
	listLife = 5 * time.Minute

	ceremonyLife = 5 * time.Minute
	// sessionIdle ends a session that nobody uses.
	sessionIdle = 5 * time.Minute
	// passkeyLife ends a session in use: after it, the person confirms again. So
	// an attestation is never far from a passkey (TS3 §2.2.1.1).
	passkeyLife = time.Hour
	// revokePasskeyLife is the same for a revocation, that has no way back.
	revokePasskeyLife = 5 * time.Minute

	maxBatch = 50
	// maxUnitKeys is for some credentials of 10 copies each, in two formats.
	maxUnitKeys = 200
	// Anybody can activate a wallet, so in its first day it gets less, and all
	// the new ones together get half of the device. Age is not a proof of use:
	// the limits of each network and of unused keys do the rest.
	newUnit        = 24 * time.Hour
	maxNewUnitKeys = 60
	// unusedKeys is how long the device keeps the keys of a wallet that nobody
	// opens. Then the person asks for the credentials again.
	unusedKeys = 90 * 24 * time.Hour
	maxLength  = 16 * 1024
)

// Config of a Service.
type Config struct {
	BaseURL string
	// WalletURL is the client_id of the wallet and the origin of its passkeys.
	WalletURL string
	// WalletName identifies the wallet solution, as in the trusted list.
	WalletName string
	// RefusedVersions are wallet versions that get no attestation: the way to
	// withdraw one with a vulnerability.
	RefusedVersions []string
	// MaxKeys is the number of keys of all the units together.
	MaxKeys int
	// MaxNewUnits is the number of units that one network can activate in newUnit.
	MaxNewUnits int
	// MaxNetworkKeys is the number of keys of all the units that one network
	// activated.
	MaxNetworkKeys int
	// Secret makes the codes of the networks. With another one, the units of
	// before count apart. Empty: a new one for each process.
	Secret string
}

// Service is the wallet provider.
type Service struct {
	cfg      Config
	key      *SigningKey
	store    units.Store
	device   wscd.Device
	webauthn *webauthn.WebAuthn
	now      func() time.Time
	// networkKey makes the codes of the networks.
	networkKey []byte

	mu         sync.Mutex
	ceremonies map[string]ceremony
	sessions   map[string]session
	lists      map[string]signedList
	// activated is when each address activated units. It is only in memory: an
	// address is personal data.
	activated map[string][]time.Time

	// making are the keys that are being made now, which the store does not have
	// yet. The device is of this process only, so this count is enough.
	makingMu sync.Mutex
	making   map[string]making

	// seenMu makes a login wait while Reclaim checks and destroys one key.
	seenMu sync.Mutex
}

// making is what one unit is making. Its New is of new units, as in units.Counts.
type making struct {
	units.Counts
	network string
}

// ceremony is a passkey operation that waits for the answer of the person.
type ceremony struct {
	data    webauthn.SessionData
	user    user
	signs   []toSign // of a signature ceremony
	expires time.Time
}

type toSign struct {
	key    units.Key
	digest []byte
}

type session struct {
	unitID string
	last   time.Time
	// passkey is when the person used the passkey.
	passkey time.Time
}

type signedList struct {
	token string
	until time.Time
}

// NewService returns a Service.
func NewService(cfg Config, key *SigningKey, store units.Store, device wscd.Device) (*Service, error) {
	_, host, ok := strings.Cut(cfg.WalletURL, "://")
	if !ok {
		return nil, fmt.Errorf("walletprovider: the wallet URL %q is not valid", cfg.WalletURL)
	}
	host, _, _ = strings.Cut(host, ":")
	if cfg.MaxKeys < 1 {
		return nil, errors.New("walletprovider: no limit of keys")
	}
	if cfg.MaxNewUnits < 1 {
		return nil, errors.New("walletprovider: no limit of new wallets")
	}
	if cfg.MaxNetworkKeys < 1 {
		return nil, errors.New("walletprovider: no limit of keys for each network")
	}
	secret := cfg.Secret
	if secret == "" {
		secret = random(32)
	}
	networkKey, err := hkdf.Key(sha256.New, []byte(secret), nil, "fikua-ohvea wallet network", sha256.Size)
	if err != nil {
		return nil, err
	}
	w, err := webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: "Fikua Ohvea Wallet", RPOrigins: []string{cfg.WalletURL}})
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, key: key, store: store, device: device, webauthn: w, now: time.Now, networkKey: networkKey,
		ceremonies: map[string]ceremony{}, sessions: map[string]session{}, lists: map[string]signedList{}, making: map[string]making{}, activated: map[string][]time.Time{}}, nil
}

// RequestError is a refused request. Code is stable, and the wallet reads it.
type RequestError struct {
	Code string
	// Reason of a wallet_revoked.
	Reason string
	Err    error
}

func (e *RequestError) Error() string {
	if e.Err != nil {
		return "walletprovider: " + e.Code + ": " + e.Err.Error()
	}
	return "walletprovider: " + e.Code
}

func (e *RequestError) Unwrap() error { return e.Err }

func refused(code string, err error) error { return &RequestError{Code: code, Err: err} }

// user is a unit for the WebAuthn library.
type user struct{ units.Unit }

func (u user) WebAuthnID() []byte          { return u.Handle }
func (u user) WebAuthnName() string        { return "Fikua Ohvea Wallet" }
func (u user) WebAuthnDisplayName() string { return "Fikua Ohvea Wallet" }
func (u user) WebAuthnCredentials() []webauthn.Credential {
	if len(u.Passkey.ID) == 0 {
		return nil
	}
	return []webauthn.Credential{u.Passkey}
}

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// Ceremony is what the wallet gives to the browser (navigator.credentials).
type Ceremony struct {
	ID      string `json:"id"`
	Options any    `json:"options"`
}

func (s *Service) begin(c ceremony, options any) Ceremony {
	now := s.now()
	c.expires = now.Add(ceremonyLife)
	id := random(24)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.ceremonies {
		if now.After(old.expires) {
			delete(s.ceremonies, k)
		}
	}
	s.ceremonies[id] = c
	return Ceremony{ID: id, Options: options}
}

// take returns a ceremony once.
func (s *Service) take(id string) (ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremonies[id]
	delete(s.ceremonies, id)
	if !ok || s.now().After(c.expires) {
		return ceremony{}, refused("ceremony_expired", nil)
	}
	return c, nil
}

func (s *Service) open(unitID string) string {
	token := random(32)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.sessions {
		if old.over(now) {
			delete(s.sessions, k)
		}
	}
	s.sessions[string(hash(token))] = session{unitID: unitID, last: now, passkey: now}
	return token
}

func (s session) over(now time.Time) bool {
	return now.Sub(s.last) > sessionIdle || now.Sub(s.passkey) > passkeyLife
}

// confirmed notes that the person of a session has just used the passkey.
func (s *Service) confirmed(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if se, ok := s.sessions[string(hash(token))]; ok {
		se.passkey = s.now()
		s.sessions[string(hash(token))] = se
	}
}

// justConfirmed refuses a session whose passkey is not of the last minutes.
func (s *Service) justConfirmed(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if se, ok := s.sessions[string(hash(token))]; !ok || s.now().Sub(se.passkey) > revokePasskeyLife {
		return refused("login_required", nil)
	}
	return nil
}

// Close ends a session.
func (s *Service) Close(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(hash(token)))
}

// unit returns the unit of a session that is alive.
func (s *Service) unit(ctx context.Context, token string) (units.Unit, error) {
	s.mu.Lock()
	k := string(hash(token))
	se, ok := s.sessions[k]
	if ok && se.over(s.now()) {
		delete(s.sessions, k)
		ok = false
	}
	if ok {
		se.last = s.now()
		s.sessions[k] = se
	}
	s.mu.Unlock()
	if !ok {
		return units.Unit{}, refused("login_required", nil)
	}
	u, err := s.store.Unit(ctx, se.unitID)
	if err != nil {
		return units.Unit{}, err
	}
	return u, valid(u)
}

func valid(u units.Unit) error {
	if u.Revoked() {
		return &RequestError{Code: "wallet_revoked", Reason: u.RevokeReason}
	}
	return nil
}

// recent are the activations of an address that still count. The caller holds mu.
func (s *Service) recent(address string) []time.Time {
	since := s.now().Add(-newUnit)
	times := slices.DeleteFunc(s.activated[address], func(t time.Time) bool { return !t.After(since) })
	if len(times) == 0 {
		delete(s.activated, address)
		return nil
	}
	s.activated[address] = times
	return times
}

// network is the code of an address: the same address has the same one, and the
// address does not come out of it without the secret.
func (s *Service) network(address string) []byte {
	mac := hmac.New(sha256.New, s.networkKey)
	mac.Write([]byte(address))
	return mac.Sum(nil)
}

// BeginAccount starts the activation of a wallet unit: it asks for a passkey.
// address is the network of the caller.
func (s *Service) BeginAccount(address string) (Ceremony, error) {
	s.mu.Lock()
	full := len(s.recent(address)) >= s.cfg.MaxNewUnits
	s.mu.Unlock()
	if full { // before the person makes a passkey that is of no use
		return Ceremony{}, refused("too_many_wallets", nil)
	}
	handle := make([]byte, 32)
	_, _ = rand.Read(handle)
	u := user{units.Unit{ID: random(16), Handle: handle}}
	options, data, err := s.webauthn.BeginRegistration(u, webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
		ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
	}))
	if err != nil {
		return Ceremony{}, err
	}
	return s.begin(ceremony{data: *data, user: u}, options), nil
}

// Account is what the wallet gets after its activation or a login.
type Account struct {
	Session string `json:"session"`
	UnitID  string `json:"unit_id"`
	// RevocationCode revokes the unit without it, for a lost device. It is
	// shown once: the provider keeps only its hash.
	RevocationCode string `json:"revocation_code,omitempty"`
	ExpiresIn      int    `json:"expires_in"`
}

// FinishAccount checks the new passkey and opens the account.
func (s *Service) FinishAccount(ctx context.Context, address, id string, answer []byte) (Account, error) {
	c, err := s.take(id)
	if err != nil {
		return Account{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return Account{}, refused("passkey_not_valid", err)
	}
	passkey, err := s.webauthn.CreateCredential(c.user, c.data, parsed)
	if err != nil {
		return Account{}, refused("passkey_not_valid", err)
	}
	s.mu.Lock()
	recent := s.recent(address)
	full := len(recent) >= s.cfg.MaxNewUnits
	if !full {
		s.activated[address] = append(recent, s.now())
	}
	s.mu.Unlock()
	if full {
		return Account{}, refused("too_many_wallets", nil)
	}
	u, now, code := c.user.Unit, s.now(), random(15)
	u.Passkey, u.CodeHash, u.CreatedAt, u.LastSeen, u.Network = *passkey, hash(code), now, now, s.network(address)
	if err := s.store.CreateUnit(ctx, u); err != nil {
		return Account{}, err
	}
	return Account{Session: s.open(u.ID), UnitID: u.ID, RevocationCode: code, ExpiresIn: int(sessionIdle.Seconds())}, nil
}

// BeginLogin asks for any passkey of this wallet.
func (s *Service) BeginLogin() (Ceremony, error) {
	options, data, err := s.webauthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return Ceremony{}, err
	}
	return s.begin(ceremony{data: *data}, options), nil
}

// FinishLogin opens a session. A revoked unit gets wallet_revoked with the
// reason: this is how the person knows it (VCR_10). expected is the unit that
// the browser has; empty: it does not know. The passkey of another unit gets
// another_wallet, so the browser does not mix two wallets of one person. When the
// unit of the browser is revoked, it always gets wallet_revoked.
func (s *Service) FinishLogin(ctx context.Context, id string, answer []byte, expected string) (Account, error) {
	c, err := s.take(id)
	if err != nil {
		return Account{}, err
	}
	if len(c.signs) > 0 || len(c.data.UserID) > 0 {
		return Account{}, refused("ceremony_expired", nil)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return Account{}, refused("passkey_not_valid", err)
	}
	var found units.Unit
	var storeErr error
	_, passkey, err := s.webauthn.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		found, storeErr = s.store.UnitByHandle(ctx, handle)
		return user{found}, storeErr
	}, c.data, parsed)
	if storeErr != nil && !errors.Is(storeErr, units.ErrNotFound) {
		return Account{}, storeErr
	}
	if errors.Is(storeErr, units.ErrNotFound) {
		// This passkey has no wallet, but the browser has one. "Unknown" would offer
		// the person a new wallet, and that loses the way back to this one.
		if expected != "" {
			if err := s.anotherWallet(ctx, expected); !errors.Is(err, units.ErrNotFound) {
				return Account{}, err
			}
		}
		return Account{}, refused("account_unknown", storeErr)
	}
	if err != nil {
		return Account{}, refused("passkey_not_valid", err)
	}
	if expected != "" && expected != found.ID {
		err := s.anotherWallet(ctx, expected)
		if errors.Is(err, units.ErrNotFound) {
			err = refused("another_wallet", err)
		}
		return Account{}, err
	}
	if err := valid(found); err != nil {
		return Account{}, err
	}
	s.seenMu.Lock()
	err = s.store.Seen(ctx, found.ID, *passkey, s.now())
	s.seenMu.Unlock()
	if err != nil {
		return Account{}, err
	}
	return Account{Session: s.open(found.ID), UnitID: found.ID, ExpiresIn: int(sessionIdle.Seconds())}, nil
}

// anotherWallet is the answer to a passkey that is not of the unit of the
// browser: wallet_revoked when that unit is revoked, because there is nothing to
// go back to, and units.ErrNotFound when there is no such unit.
func (s *Service) anotherWallet(ctx context.Context, expected string) error {
	u, err := s.store.Unit(ctx, expected)
	if err != nil {
		return err
	}
	if err := valid(u); err != nil {
		return err
	}
	return refused("another_wallet", nil)
}

// WIARequest is the body of POST /issue-wia.
type WIARequest struct {
	ClientID string          `json:"client_id"`
	JWK      json.RawMessage `json:"jwk"`
	Version  string          `json:"wallet_version"`
	// StatusPeriod is the preferred_client_status_period of the issuer.
	StatusPeriod int64 `json:"status_period,omitempty"`
}

// WIA is a signed Wallet Instance Attestation.
type WIA struct {
	WIA       string `json:"wia"`
	ExpiresIn int64  `json:"expires_in"`
	// KeyThumbprint of the bound key, for the audit event only.
	KeyThumbprint string `json:"-"`
}

// IssueWIA attests a wallet unit that has a session. The integrity check of a
// web application is what a provider can see: the account is active, the person
// used the passkey at the origin of the wallet in the last hour, and this version is not
// withdrawn.
func (s *Service) IssueWIA(ctx context.Context, token string, req WIARequest) (WIA, error) {
	u, err := s.unit(ctx, token)
	if err != nil {
		return WIA{}, err
	}
	if req.ClientID != s.cfg.WalletURL {
		return WIA{}, refused("client_id_not_valid", nil)
	}
	if req.Version == "" || slices.Contains(s.cfg.RefusedVersions, req.Version) {
		return WIA{}, refused("wallet_version_refused", nil)
	}
	holder, err := jwk.ParseKey(req.JWK)
	if err != nil {
		return WIA{}, refused("jwk_not_valid", err)
	}
	public, err := holder.PublicKey()
	if err != nil || public.KeyType().String() != "EC" {
		return WIA{}, refused("jwk_not_valid", err)
	}
	status, err := s.attest(ctx, units.ListWIA, u.ID, req.StatusPeriod)
	if err != nil {
		return WIA{}, err
	}
	now := s.now()
	signed, err := s.sign(WIAType, map[string]any{
		"iss": s.cfg.BaseURL, "sub": s.cfg.WalletURL, "iat": now.Unix(), "exp": now.Add(wiaLife).Unix(),
		"cnf":         map[string]any{"jwk": public},
		"wallet_name": s.cfg.WalletName, "wallet_version": req.Version, "wallet_link": s.cfg.WalletURL,
		"wallet_solution_certification_information": s.certification(),
		"client_status": status,
	})
	if err != nil {
		return WIA{}, err
	}
	thumbprint, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		return WIA{}, err
	}
	return WIA{WIA: signed, ExpiresIn: int64(wiaLife.Seconds()), KeyThumbprint: base64.RawURLEncoding.EncodeToString(thumbprint)}, nil
}

// certification is the page that says that neither the wallet nor its key
// storage is certified.
func (s *Service) certification() string { return s.cfg.BaseURL + "/wallet-provider/certification" }

// attest takes a new index of a list for a unit, and returns the status object.
func (s *Service) attest(ctx context.Context, list, unitID string, seconds int64) (map[string]any, error) {
	period := min(max(time.Duration(min(seconds, int64(maxStatusPeriod/time.Second)))*time.Second+time.Hour, minStatusPeriod), maxStatusPeriod)
	now := s.now()
	for range 10 {
		n, err := rand.Int(rand.Reader, big.NewInt(listSize))
		if err != nil {
			return nil, err
		}
		err = s.store.AddAttestation(ctx, units.Attestation{List: list, Index: n.Int64(), UnitID: unitID, At: now, Until: now.Add(period)})
		if errors.Is(err, units.ErrTaken) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"status": map[string]any{"status_list": map[string]any{"idx": n.Int64(), "uri": s.listURI(list)}},
			"exp":    now.Add(period).Unix(),
		}, nil
	}
	return nil, errors.New("walletprovider: no free index in the status list")
}

func (s *Service) listURI(list string) string {
	return s.cfg.BaseURL + "/wallet-provider/status-lists/" + list
}

// KeysRequest is the body of POST /keys.
type KeysRequest struct {
	Count int    `json:"count"`
	Nonce string `json:"nonce"`
	// StatusPeriod is the preferred_key_storage_status_period of the issuer.
	StatusPeriod int64 `json:"status_period,omitempty"`
}

// NewKey is a key of the unit.
type NewKey struct {
	ID  string  `json:"id"`
	JWK jwk.Key `json:"jwk"`
}

// Keys are new keys and the attestation of all of them.
type Keys struct {
	Keys           []NewKey `json:"keys"`
	KeyAttestation string   `json:"key_attestation"`
}

// CreateKeys makes keys in the WSCD and attests them. A key is only in one KA.
func (s *Service) CreateKeys(ctx context.Context, token string, req KeysRequest) (Keys, error) {
	var made []units.Key
	u, err := s.unit(ctx, token)
	if err != nil {
		return Keys{}, err
	}
	if req.Count < 1 || req.Count > maxBatch || req.Nonce == "" || len(req.Nonce) > 1024 {
		return Keys{}, refused("request_not_valid", nil)
	}
	limits := s.limits(u)
	release, err := s.reserve(ctx, u, limits, req.Count)
	if err != nil {
		return Keys{}, err
	}
	defer release()
	kept, stored := false, false
	defer func() {
		if kept {
			return
		}
		// The person has none of these keys: they do not stay in the device, nor in
		// the store, that can have them when only its answer was lost.
		ids := make([]string, len(made))
		for i, key := range made {
			ids[i] = key.ID
			s.destroy(ctx, u.ID, key.Sealed)
		}
		if stored {
			if _, err := s.store.DeleteKeys(context.WithoutCancel(ctx), u.ID, ids); err != nil {
				slog.ErrorContext(ctx, "keys that nobody has can stay in the store", "error.type", "wscd.forget", "error.message", err.Error())
			}
		}
	}()
	out := Keys{Keys: make([]NewKey, req.Count)}
	attested := make([]jwk.Key, req.Count)
	for i := range out.Keys {
		public, sealed, err := s.device.Create(u.ID)
		if err != nil {
			return Keys{}, err
		}
		id := random(16)
		made = append(made, units.Key{ID: id, UnitID: u.ID, Sealed: sealed})
		key, err := jwk.Import(public)
		if err != nil {
			return Keys{}, err
		}
		if err := key.Set(jwk.AlgorithmKey, s.key.Algorithm()); err != nil {
			return Keys{}, err
		}
		out.Keys[i], attested[i] = NewKey{ID: id, JWK: key}, key
	}
	status, err := s.attest(ctx, units.ListKA, u.ID, req.StatusPeriod)
	if err != nil {
		return Keys{}, err
	}
	now := s.now()
	out.KeyAttestation, err = s.sign(KAType, map[string]any{
		"iat": now.Unix(), "exp": now.Add(kaLife).Unix(), "nonce": req.Nonce, "attested_keys": attested,
		// Software keys and a passkey: the lowest level is the true one.
		"key_storage": []string{"iso_18045_basic"}, "user_authentication": []string{"iso_18045_basic"},
		"certification": s.certification(), "key_storage_status": status,
	})
	if err != nil {
		return Keys{}, err
	}
	stored = true
	err = s.store.AddKeys(ctx, u.ID, made, limits)
	switch {
	case errors.Is(err, units.ErrRevoked):
		// Revoked while its keys were made.
		if u, err = s.store.Unit(ctx, u.ID); err == nil {
			err = valid(u)
		}
		return Keys{}, err
	case errors.Is(err, units.ErrFull):
		return Keys{}, refused("no_room", nil)
	case err != nil:
		return Keys{}, err
	}
	kept = true
	return out, nil
}

func (s *Service) limits(u units.Unit) units.Limits {
	limits := units.Limits{Unit: maxUnitKeys, All: s.cfg.MaxKeys, Since: s.now().Add(-newUnit), Network: s.cfg.MaxNetworkKeys}
	if u.CreatedAt.After(limits.Since) {
		limits.Unit, limits.New = maxNewUnitKeys, max(s.cfg.MaxKeys/2, 1)
	}
	return limits
}

// reserve keeps room for n keys before the device makes them, so requests at
// the same time do not pass a limit together. The caller releases it when the
// store has the keys, or nobody does.
func (s *Service) reserve(ctx context.Context, u units.Unit, limits units.Limits, n int) (release func(), err error) {
	s.makingMu.Lock()
	defer s.makingMu.Unlock()
	counts, err := s.store.CountKeys(ctx, u.ID, limits.Since)
	if err != nil {
		return nil, err
	}
	for id, c := range s.making {
		if id == u.ID {
			counts.Unit += c.Unit
		}
		if len(u.Network) > 0 && c.network == string(u.Network) {
			counts.Network += c.Unit
		}
		counts.All += c.All
		counts.New += c.New
	}
	// An operator has to know it before there is no room: GET /units says who has the keys.
	switch share := limits.New; {
	case counts.All+n > s.cfg.MaxKeys, share > 0 && counts.New+n > share:
		slog.ErrorContext(ctx, "no room for more credential keys", "error.type", "wscd.full", "keys", counts.All, "keys.new_units", counts.New, "limit", s.cfg.MaxKeys)
	case (counts.All+n)*5 > s.cfg.MaxKeys*4:
		slog.WarnContext(ctx, "the room for credential keys is nearly full", "error.type", "wscd.nearly_full", "keys", counts.All, "limit", s.cfg.MaxKeys)
	}
	switch isNew := limits.New > 0; {
	case !limits.Pass(counts, n):
	case counts.All+n > limits.All:
		return nil, refused("no_room", nil)
	case counts.Network+n > limits.Network && (isNew || counts.Unit+n <= limits.Unit):
		// Not "tomorrow", and with room in the unit there is nothing to delete in it.
		slog.WarnContext(ctx, "a network has no room for more credential keys", "error.type", "wscd.network_full", "keys.network", counts.Network, "limit", limits.Network)
		return nil, refused("too_many_keys_network", nil)
	case isNew:
		return nil, refused("too_many_keys_today", nil)
	default:
		return nil, refused("too_many_keys", nil)
	}
	add := func(n int) {
		c := s.making[u.ID]
		c.network = string(u.Network)
		c.Unit, c.All = c.Unit+n, c.All+n
		if limits.New > 0 {
			c.New += n
		}
		if s.making[u.ID] = c; c.All == 0 {
			delete(s.making, u.ID)
		}
	}
	add(n)
	return func() {
		s.makingMu.Lock()
		defer s.makingMu.Unlock()
		add(-n)
	}, nil
}

// DeleteKeys destroys keys of the unit.
func (s *Service) DeleteKeys(ctx context.Context, token string, ids []string) error {
	u, err := s.unit(ctx, token)
	if err != nil {
		return err
	}
	keys, err := s.store.DeleteKeys(ctx, u.ID, ids)
	if err != nil {
		return err
	}
	for _, key := range keys {
		s.destroy(ctx, u.ID, key.Sealed)
	}
	return nil
}

// Reclaim destroys the keys of the wallets that nobody has opened for unusedKeys,
// and returns how many: without it, the room only gets smaller. A key leaves the
// device first and the store after it: when something stops this work, the next
// one still finds the key.
func (s *Service) Reclaim(ctx context.Context) (int, error) {
	s.mu.Lock()
	for address := range s.activated {
		s.recent(address)
	}
	s.mu.Unlock()
	before := s.now().Add(-unusedKeys)
	keys, err := s.store.UnusedKeys(ctx, before)
	if err != nil {
		return 0, err
	}
	byUnit := map[string][]units.Key{}
	for _, key := range keys {
		byUnit[key.UnitID] = append(byUnit[key.UnitID], key)
	}
	n := 0
	for id, keys := range byUnit {
		gone, failed := s.reclaimUnit(ctx, keys, before)
		if _, err := s.store.DeleteKeys(ctx, id, gone); err != nil {
			return n, errors.Join(failed, err)
		}
		if n += len(gone); failed != nil {
			return n, failed
		}
	}
	return n, nil
}

// reclaimUnit destroys keys of a unit in the device, and returns those that are
// gone. This takes minutes with many keys, and the person can come back
// meanwhile: the keys that are left are theirs.
func (s *Service) reclaimUnit(ctx context.Context, keys []units.Key, before time.Time) (gone []string, err error) {
	for _, key := range keys {
		back, destroyed, err := s.reclaimKey(ctx, key, before)
		if err != nil || back {
			return gone, err
		}
		if destroyed {
			gone = append(gone, key.ID)
		}
	}
	return gone, nil
}

func (s *Service) reclaimKey(ctx context.Context, key units.Key, before time.Time) (back, destroyed bool, err error) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	u, err := s.store.Unit(ctx, key.UnitID)
	if err != nil || !u.LastSeen.Before(before) {
		return err == nil, false, err
	}
	return false, s.destroy(ctx, key.UnitID, key.Sealed), nil
}

// destroy ends keys in the device, and says whether it did. If the device fails
// they stay in it, and nobody can use those that the store has forgotten: it is
// not the person's error.
func (s *Service) destroy(ctx context.Context, unitID string, sealed []byte) bool {
	if err := s.device.Destroy(unitID, sealed); err != nil {
		slog.ErrorContext(ctx, "key not destroyed in the device", "error.type", "wscd.destroy", "error.message", err.Error())
		return false
	}
	return true
}

// SignItem is something to sign (base64url) with a key of the unit.
type SignItem struct {
	KeyID  string `json:"key_id"`
	Digest string `json:"digest"`
}

// BeginSign asks the person to confirm these signatures with the passkey: the
// WSCD never signs without it (RPA_08, WIAM_15).
func (s *Service) BeginSign(ctx context.Context, token string, items []SignItem) (Ceremony, error) {
	u, err := s.unit(ctx, token)
	if err != nil {
		return Ceremony{}, err
	}
	if len(items) == 0 || len(items) > maxBatch {
		return Ceremony{}, refused("request_not_valid", nil)
	}
	ids := make([]string, len(items))
	for i, item := range items {
		ids[i] = item.KeyID
	}
	keys, err := s.store.Keys(ctx, u.ID, ids)
	if errors.Is(err, units.ErrNotFound) {
		return Ceremony{}, refused("key_unknown", err)
	}
	if err != nil {
		return Ceremony{}, err
	}
	signs := make([]toSign, len(items))
	for i, item := range items {
		digest, err := base64.RawURLEncoding.DecodeString(item.Digest)
		if err != nil || len(digest) != sha256.Size {
			return Ceremony{}, refused("request_not_valid", err)
		}
		signs[i] = toSign{key: keys[i], digest: digest}
	}
	options, data, err := s.webauthn.BeginLogin(user{u}, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return Ceremony{}, err
	}
	return s.begin(ceremony{data: *data, user: user{u}, signs: signs}, options), nil
}

// FinishSign checks the passkey and signs. The signatures are in the order of
// the items (ES256, base64url).
func (s *Service) FinishSign(ctx context.Context, token, id string, answer []byte) ([]string, error) {
	u, err := s.unit(ctx, token)
	if err != nil {
		return nil, err
	}
	c, err := s.take(id)
	if err != nil {
		return nil, err
	}
	if len(c.signs) == 0 || c.user.ID != u.ID {
		return nil, refused("ceremony_expired", nil)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return nil, refused("passkey_not_valid", err)
	}
	passkey, err := s.webauthn.ValidateLogin(user{u}, c.data, parsed)
	if err != nil {
		return nil, refused("passkey_not_valid", err)
	}
	if err := s.store.Seen(ctx, u.ID, *passkey, s.now()); err != nil {
		return nil, err
	}
	s.confirmed(token)
	out := make([]string, len(c.signs))
	for i, item := range c.signs {
		signature, err := s.device.Sign(u.ID, item.key.Sealed, item.digest)
		if errors.Is(err, wscd.ErrNoKey) {
			return nil, refused("key_unknown", err)
		}
		if err != nil {
			return nil, err
		}
		out[i] = base64.RawURLEncoding.EncodeToString(signature)
	}
	return out, nil
}

// Reasons of a revocation.
const (
	ReasonUser     = "user"     // the person asked for it
	ReasonOperator = "operator" // the provider: a vulnerability, a misuse
)

// RevokeOwn revokes the unit of a session: the person stops using this wallet.
// expected is the unit that the wallet shows. A person can have the passkeys of
// two wallets, and confirm with the other one.
func (s *Service) RevokeOwn(ctx context.Context, token, expected string) (string, error) {
	u, err := s.unit(ctx, token)
	if err != nil {
		return "", err
	}
	if expected != u.ID {
		return "", refused("another_wallet", nil)
	}
	if err := s.justConfirmed(token); err != nil {
		return "", err
	}
	s.Close(token)
	return u.ID, s.Revoke(ctx, u.ID, ReasonUser)
}

// RevokeWithCode revokes the unit of a lost device.
func (s *Service) RevokeWithCode(ctx context.Context, code string) (string, error) {
	u, err := s.store.UnitByCode(ctx, hash(strings.TrimSpace(code)))
	if errors.Is(err, units.ErrNotFound) {
		return "", refused("code_not_valid", nil)
	}
	if err != nil {
		return "", err
	}
	return u.ID, s.Revoke(ctx, u.ID, ReasonUser)
}

// Revoke revokes a unit: its attestations, and its keys for ever.
func (s *Service) Revoke(ctx context.Context, unitID, reason string) error {
	err := s.store.Revoke(ctx, unitID, reason, s.now())
	if errors.Is(err, units.ErrNotFound) {
		return refused("unit_unknown", err)
	}
	if err != nil {
		return err
	}
	s.destroy(ctx, unitID, nil)
	s.mu.Lock()
	clear(s.lists) // the next reader gets the new state
	s.mu.Unlock()
	return nil
}

// UnitSummary is a unit for the operator: no key, no passkey.
type UnitSummary struct {
	ID           string     `json:"id"`
	CreatedAt    time.Time  `json:"created_at"`
	LastSeen     time.Time  `json:"last_seen"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
	// Keys is how many it has: a misuse of the device is seen here.
	Keys int `json:"keys"`
}

// Units are all the units, for the operator.
func (s *Service) Units(ctx context.Context) ([]UnitSummary, error) {
	all, err := s.store.Units(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.store.KeysByUnit(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UnitSummary, len(all))
	for i, u := range all {
		out[i] = UnitSummary{ID: u.ID, CreatedAt: u.CreatedAt, LastSeen: u.LastSeen, RevokeReason: u.RevokeReason, Keys: keys[u.ID]}
		if u.Revoked() {
			out[i].RevokedAt = &u.RevokedAt
		}
	}
	return out, nil
}

// StatusList returns a signed status list.
func (s *Service) StatusList(ctx context.Context, list string) (string, error) {
	if list != units.ListWIA && list != units.ListKA {
		return "", refused("list_unknown", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if kept, ok := s.lists[list]; ok && s.now().Before(kept.until) {
		return kept.token, nil
	}
	revoked, err := s.store.RevokedIn(ctx, list, s.now())
	if err != nil {
		return "", err
	}
	entries := make(map[int64]uint8, len(revoked))
	for _, idx := range revoked {
		entries[idx] = 1
	}
	token, err := statuslist.Build(entries, listSize, s.listURI(list), s.key)
	if err != nil {
		return "", err
	}
	s.lists[list] = signedList{token: token, until: s.now().Add(listLife)}
	return token, nil
}

// sign returns claims as a JWT of type typ, with the certificate of the provider.
func (s *Service) sign(typ string, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	headers := jws.NewHeaders()
	chain, err := s.key.JOSEX5CChain()
	if err != nil {
		return "", err
	}
	for name, value := range map[string]any{jws.TypeKey: typ, jws.KeyIDKey: s.key.KID(), jws.X509CertChainKey: chain} {
		if err := headers.Set(name, value); err != nil {
			return "", err
		}
	}
	signed, err := jws.Sign(payload, jws.WithKey(s.key.Algorithm(), s.key.Signer(), jws.WithProtectedHeaders(headers)))
	return string(signed), err
}
