package sign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jws"
)

const (
	name       = "Sandbox Registrar (TEST)"
	identifier = "NTRES-SANDBOXREG"
)

func TestSealSignsWithItsPublishedKey(t *testing.T) {
	seal, err := NewDev(name, identifier)
	if err != nil {
		t.Fatal(err)
	}
	out, err := seal.Sign([]byte(`{"iss":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	set, err := seal.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jws.Verify(out, jws.WithKeySet(set))
	if err != nil {
		t.Fatalf("the signature does not verify with /jwks: %v", err)
	}
	if string(payload) != `{"iss":"x"}` {
		t.Errorf("payload %s", payload)
	}
	msg, err := jws.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := h.Type(); typ != "JWT" {
		t.Errorf("typ %q", typ)
	}
	if chain, ok := h.X509CertChain(); !ok || chain.Len() != 1 {
		t.Error("no x5c with the certificate of the seal")
	}
}

func TestNewSealRefusesAnotherSeal(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for want, c := range map[string]struct {
		signer, certified *ecdsa.PrivateKey
		name, identifier  string
	}{
		"another key":                    {other, key, name, identifier},
		"no P-256 key":                   {p384, p384, name, identifier},
		"not of":                         {key, key, "Another", identifier},
		"organizationIdentifier \"NTRES": {key, key, name, "NTRES-OTHER"},
	} {
		cert, err := selfSigned(c.certified, c.name, c.identifier)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewSeal(c.signer, cert, name, identifier); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error with %q", err, want)
		}
	}
}

type clock struct{ at atomic.Int64 }

func (c *clock) now() time.Time        { return time.Unix(c.at.Load(), 0) }
func (c *clock) add(d time.Duration)   { c.at.Add(int64(d / time.Second)) }
func newClock(at time.Time) (c *clock) { c = &clock{}; c.at.Store(at.Unix()); return c }

func counting(n *atomic.Int64) func([]byte) ([]byte, error) {
	return func(p []byte) ([]byte, error) { return []byte(string(p) + "#" + strconv.FormatInt(n.Add(1), 10)), nil }
}

func TestAnswersAreKeptUntilTheHourChanges(t *testing.T) {
	var signed atomic.Int64
	c := newClock(time.Date(2026, 12, 23, 10, 58, 0, 0, time.UTC))
	a := NewAnswers(counting(&signed), c.now)
	first, _ := a.Sign([]byte("p"))
	c.add(time.Minute)
	if again, _ := a.Sign([]byte("p")); string(again) != string(first) {
		t.Error("the same payload is signed again within the hour")
	}
	if got := a.Start(); !got.Equal(time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("start %v", got)
	}
	c.add(time.Minute)
	if again, _ := a.Sign([]byte("p")); string(again) == string(first) {
		t.Error("the answer of the past hour is still kept")
	}
}

func TestAnswersShareOneSignature(t *testing.T) {
	var signed atomic.Int64
	release := make(chan struct{})
	a := NewAnswers(func(p []byte) ([]byte, error) { signed.Add(1); <-release; return p, nil }, time.Now)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { _, _ = a.Sign([]byte("p")) })
	}
	close(release)
	wg.Wait()
	if n := signed.Load(); n != 1 {
		t.Errorf("%d signatures, want 1", n)
	}
}

func TestAnswersLimitNewSignatures(t *testing.T) {
	var signed atomic.Int64
	c := newClock(time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC))
	a := NewAnswers(counting(&signed), c.now)
	for i := range maxPerMinute {
		if _, err := a.Sign([]byte(strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Sign([]byte("one more")); !errors.Is(err, ErrBusy) {
		t.Errorf("got %v, want ErrBusy", err)
	}
	if _, err := a.Sign([]byte("0")); err != nil {
		t.Errorf("a kept answer is refused: %v", err)
	}
	c.add(time.Minute)
	if _, err := a.Sign([]byte("one more")); err != nil {
		t.Errorf("the limit does not end with the minute: %v", err)
	}
}

func TestAnswersMemoryHasALimit(t *testing.T) {
	a := NewAnswers(counting(new(atomic.Int64)), time.Now)
	for i := range maxKept + 5 {
		var key [32]byte
		key[0], key[1] = byte(i), byte(i>>8)
		a.put(key, nil)
	}
	if len(a.kept) > maxKept {
		t.Errorf("%d answers kept", len(a.kept))
	}
}

func TestAnswersDoNotKeepAFailure(t *testing.T) {
	fail := true
	a := NewAnswers(func(p []byte) ([]byte, error) {
		if fail {
			return nil, errors.New("down")
		}
		return p, nil
	}, time.Now)
	if _, err := a.Sign([]byte("p")); err == nil {
		t.Fatal("no error")
	}
	fail = false
	if _, err := a.Sign([]byte("p")); err != nil {
		t.Errorf("the failure is kept: %v", err)
	}
}
