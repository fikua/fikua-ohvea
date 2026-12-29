package token

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

var _ wscd.Device = (*Device)(nil)

const pin = "1234"

func first(paths ...string) string {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// open makes a SoftHSM2 token. The library reads its configuration once, so
// only one test of this process can call it.
func open(t *testing.T) (d *Device, again func()) {
	t.Helper()
	library := first("/usr/lib/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so")
	util, err := exec.LookPath("softhsm2-util")
	if library == "" || err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("SoftHSM2 is not installed")
		}
		t.Skip("SoftHSM2 is not installed")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	if out, err := exec.Command(util, "--init-token", "--free", "--label", "units", "--pin", pin, "--so-pin", "5678").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := Open(library, "other", pin); err == nil {
		t.Error("a token that does not exist")
	}
	if _, err := Open(library, "units", "0000"); err == nil {
		t.Error("a wrong PIN")
	}
	d, err = Open(library, "units", pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d, func() {
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		restarted, err := Open(library, "units", pin)
		if err != nil {
			t.Fatal(err)
		}
		d.ctx, d.session, d.handles = restarted.ctx, restarted.session, restarted.handles
	}
}

func TestDevice(t *testing.T) {
	d, restart := open(t)
	digest := sha256.Sum256([]byte("what the person signs"))
	public, id, err := d.Create("unit-a")
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := d.Create("unit-a")
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := d.Create("unit-b")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := d.Sign("unit-a", id, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Error("the signature is not valid")
	}
	for name, sign := range map[string]func() ([]byte, error){
		"the key of another unit": func() ([]byte, error) { return d.Sign("unit-b", id, digest[:]) },
		"no unit":                 func() ([]byte, error) { return d.Sign("", id, digest[:]) },
		"no key":                  func() ([]byte, error) { return d.Sign("unit-a", nil, digest[:]) },
		"another identifier":      func() ([]byte, error) { return d.Sign("unit-a", []byte("x"), digest[:]) },
		"not a digest":            func() ([]byte, error) { return d.Sign("unit-a", id, []byte("text")) },
	} {
		if _, err := sign(); err == nil {
			t.Error(name)
		}
	}

	attributes, err := d.ctx.GetAttributeValue(d.session, d.handles["unit-a"][string(id)], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil)})
	if err != nil || attributes[0].Value[0] != 1 || attributes[1].Value[0] != 0 {
		t.Errorf("the private key can leave the token: %v %v", attributes, err)
	}
	// The keys that were made before this process.
	if restart(); len(d.handles["unit-a"]) != 2 || len(d.handles["unit-b"]) != 1 {
		t.Fatal(d.handles)
	}
	if _, err := d.Sign("unit-a", id, digest[:]); err != nil {
		t.Error(err)
	}

	if err := d.Destroy("unit-a", id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign("unit-a", id, digest[:]); !errors.Is(err, wscd.ErrNoKey) {
		t.Errorf("a destroyed key: %v", err)
	}
	if _, err := d.Sign("unit-a", second, digest[:]); err != nil {
		t.Error("the other key of the unit is lost")
	}
	if err := d.Destroy("unit-a", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign("unit-a", second, digest[:]); err == nil {
		t.Error("a key of a revoked unit signs")
	}
	if _, err := d.Sign("unit-b", other, digest[:]); err != nil {
		t.Error("the key of the other unit is lost")
	}
	// Not only forgotten: they are not in the token any more.
	if err := d.load(); err != nil || len(d.handles) != 1 || len(d.handles["unit-b"]) != 1 {
		t.Errorf("%v, %v", err, d.handles)
	}
	if err := d.Destroy("unit-a", id); err != nil {
		t.Errorf("a key that is not there: %v", err)
	}
}
