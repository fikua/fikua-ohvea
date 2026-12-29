package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/pgtest"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/passkeytest"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/units"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

const wallet = "https://wallet.example"

type provider struct {
	*httptest.Server
	t      *testing.T
	public *ecdsa.PublicKey
}

// newProvider runs the service on PostgreSQL when there is one, and in memory.
func newProvider(t *testing.T) *provider {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := walletprovider.NewSigningKey(priv, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	device, err := wscd.NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	var store units.Store = units.NewMemory()
	if url := pgtest.URL(t); url != "" {
		pg, err := units.OpenPostgres(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pg.Close)
		store = pg
	}
	service, err := walletprovider.NewService(walletprovider.Config{MaxKeys: 100, MaxNewUnits: 20, MaxNetworkKeys: 90, BaseURL: "https://wp.example", WalletURL: wallet, WalletName: "W", RefusedVersions: []string{"0.1"}}, key, store, device)
	if err != nil {
		t.Fatal(err)
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer operator" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux := http.NewServeMux()
	NewHandler(service, guard, nil).Routes(mux)
	srv := httptest.NewServer(WithCORS(mux, wallet))
	t.Cleanup(srv.Close)
	return &provider{srv, t, &priv.PublicKey}
}

func (p *provider) call(path, session string, body any) (int, map[string]json.RawMessage) {
	p.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, p.URL+"/wallet-provider/"+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]json.RawMessage{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func text(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// ceremony runs path/begin and path/finish with the passkey.
func (p *provider) ceremony(path, session string, begin any, do func(json.RawMessage) json.RawMessage) (int, map[string]json.RawMessage) {
	p.t.Helper()
	status, c := p.call(path+"/begin", session, begin)
	if status != http.StatusOK {
		return status, c
	}
	return p.call(path+"/finish", session, map[string]any{"id": text(c["id"]), "credential": do(c["options"])})
}

func (p *provider) activate() (*passkeytest.Passkey, string, string) {
	p.t.Helper()
	passkey := passkeytest.New(wallet, "wallet.example")
	status, account := p.ceremony("account", "", nil, passkey.Create)
	if status != http.StatusOK {
		p.t.Fatalf("activation: %d %s", status, account["error"])
	}
	return passkey, text(account["session"]), text(account["revocation_code"])
}

func (p *provider) claims(token, typ string) map[string]any {
	p.t.Helper()
	msg, err := jws.Parse([]byte(token))
	if err != nil {
		p.t.Fatal(err)
	}
	if got, _ := msg.Signatures()[0].ProtectedHeaders().Type(); got != typ {
		p.t.Errorf("typ %q, want %q", got, typ)
	}
	payload, err := jws.Verify([]byte(token), jws.WithKey(jwa.ES256(), p.public))
	if err != nil {
		p.t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(payload, &out)
	return out
}

func holder(t *testing.T) json.RawMessage {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := jwk.Import(&priv.PublicKey)
	raw, _ := json.Marshal(k)
	return raw
}

func (p *provider) wia(session string, change map[string]any) (int, map[string]json.RawMessage) {
	body := map[string]any{"client_id": wallet, "jwk": holder(p.t), "wallet_version": "1.0"}
	for k, v := range change {
		body[k] = v
	}
	return p.call("issue-wia", session, body)
}

func TestWIAContent(t *testing.T) {
	p := newProvider(t)
	_, session, _ := p.activate()
	status, out := p.wia(session, map[string]any{"status_period": 400 * 24 * 3600})
	if status != http.StatusOK {
		t.Fatal(status, out)
	}
	c := p.claims(text(out["wia"]), walletprovider.WIAType)
	now := float64(time.Now().Unix())
	if life := c["exp"].(float64) - now; life <= 0 || life >= 24*3600 {
		t.Errorf("a WIA lives %v s, TS3 asks for less than 24 h", life)
	}
	if c["sub"] != wallet || c["wallet_name"] != "W" || c["wallet_version"] != "1.0" || c["wallet_solution_certification_information"] == nil {
		t.Errorf("claims: %v", c)
	}
	status1 := c["client_status"].(map[string]any)
	if kept := status1["exp"].(float64) - now; kept < 400*24*3600 {
		t.Errorf("the status is kept %v s, the issuer asked for 400 days", kept)
	}
	_, second := p.wia(session, nil)
	c2 := p.claims(text(second["wia"]), walletprovider.WIAType)["client_status"].(map[string]any)
	if c2["exp"].(float64)-now < 31*24*3600 {
		t.Error("the status is kept less than 31 days")
	}
	if index(status1) == index(c2) {
		t.Error("two WIAs with the same index can be linked")
	}
}

func index(status map[string]any) int64 {
	return int64(status["status"].(map[string]any)["status_list"].(map[string]any)["idx"].(float64))
}

func TestOnlyAnActiveAccountGetsAttestations(t *testing.T) {
	p := newProvider(t)
	_, session, _ := p.activate()
	for name, c := range map[string]struct {
		session string
		change  map[string]any
		status  int
		code    string
	}{
		"no account":        {"", nil, 401, "login_required"},
		"another client":    {session, map[string]any{"client_id": "https://evil.example"}, 400, "client_id_not_valid"},
		"withdrawn version": {session, map[string]any{"wallet_version": "0.1"}, 403, "wallet_version_refused"},
		"no version":        {session, map[string]any{"wallet_version": ""}, 403, "wallet_version_refused"},
		"bad key":           {session, map[string]any{"jwk": map[string]string{"kty": "nope"}}, 400, "jwk_not_valid"},
	} {
		if status, out := p.wia(c.session, c.change); status != c.status || text(out["error"]) != c.code {
			t.Errorf("%s: %d %s", name, status, out["error"])
		}
	}
}

func TestPasskeyIsChecked(t *testing.T) {
	p := newProvider(t)
	passkey, _, _ := p.activate()
	if status, out := p.ceremony("login", "", nil, passkey.Get); status != 200 || text(out["session"]) == "" {
		t.Fatalf("login: %d %s", status, out["error"])
	}
	passkey.NoVerification = true
	if status, _ := p.ceremony("login", "", nil, passkey.Get); status != 401 {
		t.Errorf("a login without verifying the person: %d", status)
	}
	passkey.NoVerification = false
	passkey.Origin = "https://evil.example"
	if status, _ := p.ceremony("login", "", nil, passkey.Get); status != 401 {
		t.Errorf("a login from another origin: %d", status)
	}
	stranger := passkeytest.New(wallet, "wallet.example")
	stranger.Create(json.RawMessage(`{"publicKey":{"challenge":"x","user":{"id":"AAAA"}}}`))
	if status, out := p.ceremony("login", "", nil, stranger.Get); status != 401 || text(out["error"]) != "account_unknown" {
		t.Errorf("a passkey with no account: %d %s", status, out["error"])
	}
	_, c := p.call("login/begin", "", nil)
	answer := map[string]any{"id": text(c["id"]), "credential": json.RawMessage(`{}`)}
	p.call("login/finish", "", answer)
	if _, out := p.call("login/finish", "", answer); text(out["error"]) != "ceremony_expired" {
		t.Errorf("a ceremony was used twice: %s", out["error"])
	}
}

type madeKeys struct {
	Keys []struct {
		ID  string
		JWK json.RawMessage
	}
}

func (p *provider) keys(session string, n int) (madeKeys, map[string]any) {
	p.t.Helper()
	status, out := p.call("keys", session, map[string]any{"count": n, "nonce": "n-1"})
	if status != http.StatusOK {
		p.t.Fatal(status, text(out["error"]))
	}
	var made madeKeys
	_ = json.Unmarshal(out["keys"], &made.Keys)
	return made, p.claims(text(out["key_attestation"]), walletprovider.KAType)
}

func TestKeysAreAttestedAndSignOnlyWithThePasskey(t *testing.T) {
	p := newProvider(t)
	passkey, session, _ := p.activate()
	made, ka := p.keys(session, 3)
	if len(made.Keys) != 3 || len(ka["attested_keys"].([]any)) != 3 || ka["nonce"] != "n-1" || ka["key_storage_status"] == nil || ka["certification"] == nil {
		t.Fatalf("%v", ka)
	}
	data := []byte("header.payload")
	digest := sha256.Sum256(data)
	items := map[string]any{"items": []map[string]string{{"key_id": made.Keys[1].ID, "digest": base64.RawURLEncoding.EncodeToString(digest[:])}}}
	status, out := p.ceremony("sign", session, items, passkey.Get)
	if status != http.StatusOK {
		t.Fatal(status, text(out["error"]))
	}
	var signatures []string
	_ = json.Unmarshal(out["signatures"], &signatures)
	raw, _ := base64.RawURLEncoding.DecodeString(signatures[0])
	key, _ := jwk.ParseKey(made.Keys[1].JWK)
	var public ecdsa.PublicKey
	if err := jwk.Export(key, &public); err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(&public, digest[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		t.Error("the signature is not of this key")
	}

	passkey.NoVerification = true
	if status, _ := p.ceremony("sign", session, items, passkey.Get); status != 401 {
		t.Errorf("a signature without verifying the person: %d", status)
	}
	passkey.NoVerification = false

	// A login answer does not sign, and another unit cannot use these keys.
	other, otherSession, _ := p.activate()
	if status, out := p.ceremony("sign", otherSession, items, other.Get); text(out["error"]) != "key_unknown" {
		t.Errorf("another unit used the key: %d %s", status, out["error"])
	}
	p.call("keys/delete", session, map[string]any{"ids": []string{made.Keys[1].ID}})
	if _, out := p.ceremony("sign", session, items, passkey.Get); text(out["error"]) != "key_unknown" {
		t.Errorf("a deleted key signs: %s", out["error"])
	}
	for _, body := range []map[string]any{{"count": 0, "nonce": "n"}, {"count": 51, "nonce": "n"}, {"count": 1}} {
		if status, _ := p.call("keys", session, body); status != 400 {
			t.Errorf("%v: %d", body, status)
		}
	}
}

func (p *provider) list(name string) string {
	p.t.Helper()
	resp, err := http.Get(p.URL + "/wallet-provider/status-lists/" + name)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return p.claims(string(body), "statuslist+jwt")["status_list"].(map[string]any)["lst"].(string)
}

func TestRevocation(t *testing.T) {
	for name, revoke := range map[string]func(p *provider, session, code, unit string) (int, string){
		"by the person": func(p *provider, session, _, unit string) (int, string) {
			// The passkey of another wallet of the person does not revoke this one.
			for _, other := range []string{"", "another"} {
				if status, out := p.call("revoke", session, map[string]string{"unit_id": other}); status != 403 || text(out["error"]) != "another_wallet" {
					p.t.Errorf("unit %q: %d %v", other, status, out)
				}
			}
			status, _ := p.call("revoke", session, map[string]string{"unit_id": unit})
			return status, "user"
		},
		"with the code": func(p *provider, _, code, _ string) (int, string) {
			status, _ := p.call("revoke", "", map[string]string{"code": " " + code + "\n"})
			return status, "user"
		},
		"by the operator": func(p *provider, _, _, unit string) (int, string) {
			if status, _ := p.call("units/"+unit+"/revoke", "", nil); status != 401 {
				p.t.Errorf("anybody can revoke a wallet: %d", status)
			}
			status, _ := p.call("units/"+unit+"/revoke", "operator", nil)
			return status, "operator"
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProvider(t)
			passkey := passkeytest.New(wallet, "wallet.example")
			_, account := p.ceremony("account", "", nil, passkey.Create)
			session := text(account["session"])
			p.wia(session, nil)
			p.keys(session, 1)
			wia, ka := p.list("wia"), p.list("ka")
			status, reason := revoke(p, session, text(account["revocation_code"]), text(account["unit_id"]))
			if status != http.StatusOK {
				t.Fatal(status)
			}
			if p.list("wia") == wia || p.list("ka") == ka {
				t.Error("the status lists did not change")
			}
			status, out := p.ceremony("login", "", nil, passkey.Get)
			if status != 403 || text(out["error"]) != "wallet_revoked" || text(out["reason"]) != reason {
				t.Errorf("the person does not know it: %d %s %s", status, out["error"], out["reason"])
			}
			if status, _ := p.wia(session, nil); status == http.StatusOK {
				t.Error("a revoked wallet got a WIA")
			}
		})
	}
	p := newProvider(t)
	if status, _ := p.call("revoke", "", map[string]string{"code": "guess"}); status != 400 {
		t.Errorf("a wrong code: %d", status)
	}
}

func TestOnlyTheWalletCallsFromABrowser(t *testing.T) {
	p := newProvider(t)
	for origin, want := range map[string]string{wallet: wallet, "https://evil.example": ""} {
		req, _ := http.NewRequest(http.MethodOptions, p.URL+"/wallet-provider/issue-wia", strings.NewReader(""))
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("%s: %q", origin, got)
		}
	}
}

func TestNetwork(t *testing.T) {
	for _, c := range []struct{ header, remote, want string }{
		{"203.0.113.7", "10.0.0.2:99", "203.0.113.7"},
		{"::ffff:203.0.113.7", "10.0.0.2:99", "203.0.113.7"},
		{"2001:db8:1:2ff::1", "10.0.0.2:99", "2001:db8:1::/48"},
		{"2001:db8:1:9901:9::7", "10.0.0.2:99", "2001:db8:1::/48"},
		{"2001:db8:2::7", "10.0.0.2:99", "2001:db8:2::/48"},
		{"", "10.0.0.2:99", "10.0.0.2"},
		{"not an address", "10.0.0.2:99", ""},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = c.remote
		if c.header != "" {
			r.Header.Set("Cf-Connecting-Ip", c.header)
		}
		if got := network(r); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestTooManyWalletsOfOneNetwork(t *testing.T) {
	p := newProvider(t)
	for range 20 {
		p.activate()
	}
	if status, body := p.call("account/begin", "", nil); status != http.StatusTooManyRequests || text(body["error"]) != "too_many_wallets" {
		t.Errorf("%d %v", status, body)
	}
}
