package regcert_test

import (
	"encoding/json"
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

func find(t *testing.T, r *register.Register, identifier, service, use string) regcert.Certificate {
	t.Helper()
	c, ok := issuer.Find(r, identifier, service, use, now)
	if !ok {
		t.Fatalf("no certificate for %s/%s/%s", identifier, service, use)
	}
	return c
}

// statusOf reads the status of c in the list of r.
func statusOf(t *testing.T, r *register.Register, c regcert.Certificate) byte {
	t.Helper()
	raw, err := issuer.StatusList(r, now)
	if err != nil {
		t.Fatal(err)
	}
	idx := c.Status.StatusList.Idx
	return raw[idx/4] >> (idx % 4 * 2) & 0b11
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
	for _, q := range [][3]string{
		{"NTRES-SANDBOXRP", "demo-portal", ""}, {"NTRES-SANDBOXRP", "demo-portal", "other"},
		{"NTRES-SANDBOXRP", "pid-issuer", ""}, {"NTRES-NOBODY", "demo-portal", "demo-portal-pid-sign-in"},
	} {
		if _, ok := issuer.Find(r, q[0], q[1], q[2], now); ok {
			t.Errorf("%v has a certificate", q)
		}
	}
}

// What the register changes, the list revokes, and nothing else.
func TestAChangeRevokesTheCertificate(t *testing.T) {
	before := load(t)
	rp := find(t, before, "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in")
	pid := find(t, before, "NTRES-SANDBOXPID", "pid-issuer", "")
	if statusOf(t, before, rp) != 0 || statusOf(t, before, pid) != 0 {
		t.Fatal("a certificate in force is not valid")
	}
	again, _ := issuer.Find(before, "NTRES-SANDBOXRP", "demo-portal", "demo-portal-pid-sign-in", now.Add(time.Hour))
	if again.Status != rp.Status || again.ID != rp.ID {
		t.Error("the same data have another index an hour later")
	}

	last := "        isIntermediary: false\n        status: active\n        createdAt: *start\n"
	raw := string(data.Register)
	at := strings.LastIndex(raw, last)
	for name, changed := range map[string]string{
		"another purpose": strings.Replace(raw, "Sign in to the demo portal with the PID.", "Something else.", 1),
		"suspended":       raw[:at] + "        isIntermediary: false\n        status: suspended\n        suspendedAt: 2027-01-01T00:00:00Z\n        createdAt: *start\n",
	} {
		after, err := register.Load([]byte(changed), "https://registrar.example")
		if err != nil {
			t.Fatal(name, err)
		}
		if statusOf(t, after, rp) != 1 {
			t.Errorf("%s: the certificate is still valid", name)
		}
		if statusOf(t, after, pid) != 0 {
			t.Errorf("%s: the certificate of another service is revoked", name)
		}
	}
}
