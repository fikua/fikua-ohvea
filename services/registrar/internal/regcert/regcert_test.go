package regcert_test

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

var now = time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)

var issuer = regcert.New("https://registrar.example")

func load(t *testing.T, replacements ...string) *register.Register {
	t.Helper()
	raw := string(data.Register)
	for i := 0; i < len(replacements); i += 2 {
		if !strings.Contains(raw, replacements[i]) {
			t.Fatalf("register.yaml has no %q", replacements[i])
		}
		raw = strings.Replace(raw, replacements[i], replacements[i+1], 1)
	}
	r, err := register.Load([]byte(raw), "https://registrar.example")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// inForce gets the certificates of r with the indexes of ledger.
func inForce(t *testing.T, r *register.Register, ledger regcert.Ledger) regcert.InForce {
	t.Helper()
	f, err := issuer.InForce(context.Background(), r, ledger, now)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func lookup(r *register.Register, f regcert.InForce, identifier, service, use string) (regcert.Certificate, bool) {
	p, _ := r.Party(identifier)
	if len(p.Identifier) == 0 {
		return regcert.Certificate{}, false
	}
	return f.Find(p, service, use, now)
}

func find(t *testing.T, r *register.Register, identifier, service, use string) regcert.Certificate {
	t.Helper()
	return findIn(t, r, inForce(t, r, &regcert.Memory{}), identifier, service, use)
}

func findIn(t *testing.T, r *register.Register, f regcert.InForce, identifier, service, use string) regcert.Certificate {
	t.Helper()
	c, ok := lookup(r, f, identifier, service, use)
	if !ok {
		t.Fatalf("no certificate for %s/%s/%s", identifier, service, use)
	}
	return c
}

// statusOf reads the status of c in the list of f.
func statusOf(f regcert.InForce, c regcert.Certificate) byte {
	idx := c.Status.StatusList.Idx
	return f.StatusList()[idx/4] >> (idx % 4 * 2) & 0b11
}

// The members of TS 119 475 v1.2.1, tables 7 to 9, and those of the ARF.
func TestTheCertificateOfAnIntendedUse(t *testing.T) {
	c := find(t, load(t), "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in")
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"name", "sub", "sub_ln", "country", "registry_uri", "srv_description", "entitlements", "privacy_policy", "info_uri", "support_uri",
		"supervisory_authority", "policy_id", "certificate_policy", "iat", "exp", "status", "purpose", "credentials", "intended_use_id", "service_id", "service_name"} {
		if m[name] == nil {
			t.Errorf("no %s", name)
		}
	}
	if m["provides_attestations"] != nil {
		t.Error("a service that issues nothing says that it does")
	}
	if len(c.Credentials) != 1 || len(c.Credentials[0].Claim) != 3 || c.Purpose[0].Value == "" {
		t.Errorf("credentials %+v, purpose %+v", c.Credentials, c.Purpose)
	}
	if c.ExpiresAt-c.IssuedAt > 366*24*3600 {
		t.Error("valid for more than 12 months")
	}
}

func TestTheCertificateOfAnIssuer(t *testing.T) {
	c := find(t, load(t), "NTRES-SANDBOXPID", "pid-issuer", "")
	if len(c.Provides) != 2 || c.Provides[0].Meta.VCTValues[0] != "urn:eudi:pid:1" || c.Provides[1].Meta.DoctypeValue != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("provides %+v", c.Provides)
	}
	if c.Purpose != nil || c.IntendedUse != "" {
		t.Error("an issuer has an intended use (ARF RPRC_05)")
	}
}

func TestNoCertificate(t *testing.T) {
	r := load(t)
	f := inForce(t, r, &regcert.Memory{})
	for _, q := range [][3]string{
		{"NTRES-SANDBOXRP", "demo-portal", ""}, {"NTRES-SANDBOXRP", "demo-portal", "other"},
		{"NTRES-SANDBOXRP", "pid-issuer", ""}, {"NTRES-NOBODY", "demo-portal", "demo-portal-pid-sign-in"},
	} {
		if _, ok := lookup(r, f, q[0], q[1], q[2]); ok {
			t.Errorf("%v has a certificate", q)
		}
	}
}

// What the register changes, the list revokes for ever, and nothing else.
func TestAChangeRevokesTheCertificate(t *testing.T) {
	before := load(t)
	raw := string(data.Register)
	last := "        isIntermediary: false\n        status: active\n        createdAt: *start\n"
	at := strings.LastIndex(raw, last)
	for name, changed := range map[string]string{
		"another purpose": strings.Replace(raw, "Sign in to the demo portal with the PID.", "Something else.", 1),
		"suspended":       raw[:at] + "        isIntermediary: false\n        status: suspended\n        suspendedAt: 2027-01-01T00:00:00Z\n        createdAt: *start\n",
	} {
		ledger := &regcert.Memory{}
		first := inForce(t, before, ledger)
		rp := findIn(t, before, first, "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in")
		pid := findIn(t, before, first, "NTRES-SANDBOXPID", "pid-issuer", "")
		if statusOf(first, rp) != 0 || statusOf(first, pid) != 0 {
			t.Fatal("a certificate in force is not valid")
		}
		if same := findIn(t, before, inForce(t, before, ledger), "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in"); same.Status != rp.Status || same.ID != rp.ID {
			t.Error("the same data have another index")
		}

		after, err := register.Load([]byte(changed), "https://registrar.example")
		if err != nil {
			t.Fatal(name, err)
		}
		if issuer.Changed(first, before, now) || !issuer.Changed(first, after, now) {
			t.Errorf("%s: the change is not seen", name)
		}
		second := inForce(t, after, ledger)
		if statusOf(second, rp) != 1 {
			t.Errorf("%s: the certificate is still valid", name)
		}
		if statusOf(second, pid) != 0 {
			t.Errorf("%s: the certificate of another service is revoked", name)
		}

		// The data of before come back, and what was revoked does not.
		third := inForce(t, before, ledger)
		if statusOf(third, rp) != 1 {
			t.Errorf("%s: a revoked certificate is valid again", name)
		}
		if again := findIn(t, before, third, "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in"); statusOf(third, again) != 0 {
			t.Errorf("%s: the new certificate is not valid", name)
		}
	}
}

func TestTheListIsFull(t *testing.T) {
	ledger := &regcert.Memory{}
	ids := make([]string, regcert.ListSize+1)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	if _, err := ledger.Sync(context.Background(), ids[1:]); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Sync(context.Background(), ids); !errors.Is(err, regcert.ErrFull) {
		t.Errorf("got %v", err)
	}
}
