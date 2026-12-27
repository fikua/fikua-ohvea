package sdjwtverify

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func disclose(t *testing.T, elements ...any) *disclosure {
	t.Helper()
	raw, err := json.Marshal(elements)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseDisclosure(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func sd(ds ...*disclosure) []any {
	out := []any{}
	for _, d := range ds {
		out = append(out, d.digest)
	}
	return out
}

func TestProcessPayload(t *testing.T) {
	type object = map[string]any
	name := disclose(t, "s1", "given_name", "Alex")
	city := disclose(t, "s2", "locality", "Girona")
	street := disclose(t, "s3", "street_address", "Carrer Fals 1")
	address := disclose(t, "s4", "address", object{"_sd": sd(city, street), "country": "ES"})
	es := disclose(t, "s5", "ES")
	fr := disclose(t, "s6", "FR")
	element := func(d *disclosure) any { return object{"...": d.digest} }
	reserved := func(claim string) *disclosure { return disclose(t, "s7", claim, "x") }
	send := func(ds ...*disclosure) []*disclosure { return ds }

	tests := []struct {
		name    string
		payload object
		send    []*disclosure
		want    object
		wantErr string
	}{
		{"visible and disclosed", object{"vct": "x", "sex": "9", "_sd_alg": "sha-256", "_sd": sd(name, city)}, send(name),
			object{"vct": "x", "sex": "9", "given_name": "Alex"}, ""},
		{"visible object", object{"address": object{"_sd": sd(city, street)}}, send(city), object{"address": object{"locality": "Girona"}}, ""},
		{"disclosure inside a disclosure", object{"_sd": sd(address)}, send(address, city),
			object{"address": object{"locality": "Girona", "country": "ES"}}, ""},
		{"the inner one without the outer one", object{"_sd": sd(address)}, send(city), nil, "not part of the credential"},
		{"array elements", object{"nationalities": []any{element(es), element(fr), "PT"}}, send(fr), object{"nationalities": []any{"FR", "PT"}}, ""},
		{"nothing disclosed", object{"address": object{"_sd": sd(city)}}, nil, object{"address": object{}}, ""},
		{"not signed", object{"_sd": sd(name)}, send(name, city), nil, "not part of the credential"},
		{"no _sd at all", object{"vct": "x"}, send(name), nil, "not part of the credential"},
		{"sent twice", object{"_sd": sd(name)}, send(name, disclose(t, "s1", "given_name", "Alex")), nil, "comes twice"},
		{"replaces a visible claim", object{"given_name": "Pau", "_sd": sd(name)}, send(name), nil, `"given_name" comes twice`},
		{"two disclosures, one name", object{"_sd": append(sd(name), sd(disclose(t, "s8", "given_name", "Pau"))...)},
			send(name, disclose(t, "s8", "given_name", "Pau")), nil, `"given_name" comes twice`},
		{"digest twice", object{"_sd": sd(name), "address": object{"_sd": sd(name)}}, send(name), nil, "digest is in the credential twice"},
		{"digest twice, not disclosed", object{"_sd": sd(name, name)}, nil, nil, "digest is in the credential twice"},
		{"claim as an element", object{"a": []any{element(name)}}, send(name), nil, "place of an array element"},
		{"element as a claim", object{"_sd": sd(es)}, send(es), nil, "place of a claim"},
		{"name _sd", object{"_sd": sd(reserved("_sd"))}, send(reserved("_sd")), nil, "reserved"},
		{"name ...", object{"_sd": sd(reserved("..."))}, send(reserved("...")), nil, "reserved"},
		{"exp", object{"_sd": sd(reserved("exp"))}, send(reserved("exp")), nil, "cannot come in a disclosure"},
		{"_sd_alg", object{"_sd": sd(reserved("_sd_alg"))}, send(reserved("_sd_alg")), nil, "cannot come in a disclosure"},
		{"exp inside an object is another claim", object{"a": object{"_sd": sd(reserved("exp"))}}, send(reserved("exp")), object{"a": object{"exp": "x"}}, ""},
		{"inside cnf", object{"cnf": object{"_sd": sd(name)}}, send(name), nil, "not part of the credential"},
		{"_sd is not an array", object{"_sd": "x"}, nil, nil, "_sd is not an array"},
		{"digest is not a string", object{"_sd": []any{1.0}}, nil, nil, "not a string"},
		{"element digest is not a string", object{"a": []any{object{"...": 1.0}}}, nil, nil, "not a string"},
		{"... with another key in an element", object{"a": []any{object{"...": es.digest, "x": 1.0}}}, send(es), nil, "reserved"},
		{"... outside an array", object{"a": object{"...": "x"}}, nil, nil, "reserved"},
		{"other hash", object{"_sd_alg": "sha-512", "_sd": sd(name)}, send(name), nil, "_sd_alg"},
		{"hash is null", object{"_sd_alg": nil}, nil, nil, "_sd_alg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, d := range tt.send {
				d.used = false
			}
			got, err := processPayload(tt.payload, tt.send)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got %v, %v; want an error with %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestParseDisclosureRefusesOtherShapes(t *testing.T) {
	for _, raw := range []string{`{"a":1}`, `["s"]`, `["s","n","v","x"]`, `[1,"n","v"]`, `["s",2,"v"]`, `nope`} {
		if _, err := parseDisclosure(base64.RawURLEncoding.EncodeToString([]byte(raw))); err == nil {
			t.Errorf("%s was accepted", raw)
		}
	}
	if _, err := parseDisclosure("%%%"); err == nil {
		t.Error("a string that is not base64url was accepted")
	}
}

func TestSelect(t *testing.T) {
	type object = map[string]any
	claims := object{
		"given_name": "Alex", "nothing": nil, "hidden": object{}, "none": []any{},
		"address": object{"locality": "Girona", "country": "ES", "geo": object{"lat": 1.0, "lon": 2.0}},
	}
	tests := []struct {
		ask     string
		want    object
		wantErr string // the list of missing claims
	}{
		{"", object{}, ""},
		{"given_name", object{"given_name": "Alex"}, ""},
		{"address.locality", object{"address": object{"locality": "Girona"}}, ""},
		{"address.locality address.geo.lat", object{"address": object{"locality": "Girona", "geo": object{"lat": 1.0}}}, ""},
		{"address.locality address", object{"address": claims["address"]}, ""},
		{"nothing", object{"nothing": nil}, ""},
		{"family_name", nil, "family_name"},
		{"given_name address.region email", nil, "address.region, email"},
		{"address address.region", nil, "address.region"},
		{"given_name.first", nil, "given_name.first"},
		{"hidden none", nil, "hidden, none"},
	}
	for _, tt := range tests {
		t.Run(tt.ask, func(t *testing.T) {
			var paths [][]string
			for _, name := range strings.Fields(tt.ask) {
				paths = append(paths, strings.Split(name, "."))
			}
			got, err := Select(claims, paths)
			if tt.wantErr != "" {
				if err == nil || !strings.HasSuffix(err.Error(), ": "+tt.wantErr) {
					t.Fatalf("got %v, %v; want the missing claims %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}
