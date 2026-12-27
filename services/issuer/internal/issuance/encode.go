package issuance

import (
	"fmt"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/mdoc"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/sdjwt"
)

// The credential data of a record is keyed by data identifier (see
// internal/claimset). The functions here place each value at the claim
// path of one format, with that format's encoding.

// addSDJWTClaims adds data to b as schema lays it out. A one-segment path
// is a top-level claim; a two-segment path is a member of a top-level
// object (address.locality). A claim with disclosability "MUST NOT" stays
// visible; every other claim is selectively disclosable, and so is each element
// of a list and each part of a place.
func addSDJWTClaims(b *sdjwt.Builder, schema *registryclient.FormatSchema, data map[string]any) error {
	var objectOrder []string
	objects := map[string][]sdjwt.Member{}
	for _, c := range schema.Claims {
		raw, ok := data[c.DataIdentifier]
		if !ok {
			continue
		}
		value, err := jsonValue(c.ValueType, raw)
		if err != nil {
			return fmt.Errorf("%s: %w", c.DataIdentifier, err)
		}
		selective := c.Disclosability != registryclient.DisclosabilityMustNot
		switch len(c.Path) {
		case 1:
			if selective {
				b.SelectiveClaim(c.Path[0], members(value))
			} else {
				b.PlainClaim(c.Path[0], value)
			}
		case 2:
			parent := c.Path[0]
			if _, seen := objects[parent]; !seen {
				objectOrder = append(objectOrder, parent)
			}
			objects[parent] = append(objects[parent], sdjwt.Member{Name: c.Path[1], Value: value, Selective: selective})
		default:
			return fmt.Errorf("%s: claim paths longer than two segments are not supported", c.DataIdentifier)
		}
	}
	for _, parent := range objectOrder {
		b.ObjectClaim(parent, objects[parent])
	}
	return nil
}

// members makes each part of a place selectively disclosable (ARF 3.0 PID_21).
// Any other value stays as it is.
func members(value any) any {
	place, ok := value.(map[string]string)
	if !ok {
		return value
	}
	out := make([]sdjwt.Member, 0, len(place))
	for name, part := range place {
		out = append(out, sdjwt.Member{Name: name, Value: part, Selective: true})
	}
	return out
}

// addMdocElements adds data to b as schema lays it out: one element per
// claim, encoded by its value type (ISO 18013-5: full-date, uint, arrays
// and maps; bstr for an image).
func addMdocElements(b *mdoc.Builder, schema *registryclient.FormatSchema, data map[string]any) error {
	for _, c := range schema.Claims {
		raw, ok := data[c.DataIdentifier]
		if !ok {
			continue
		}
		if len(c.Path) != 1 {
			return fmt.Errorf("%s: an mdoc element has a one-segment path", c.DataIdentifier)
		}
		id := c.Path[0]
		switch c.ValueType {
		case registryclient.ValueDate:
			s, ok := raw.(string)
			if !ok {
				return fmt.Errorf("%s: a date must be a string", c.DataIdentifier)
			}
			b.DateElement(id, s)
		case registryclient.ValueImage:
			// Only the opt-out is supported: an empty portrait.
			b.Element(id, []byte{})
		default:
			value, err := jsonValue(c.ValueType, raw)
			if err != nil {
				return fmt.Errorf("%s: %w", c.DataIdentifier, err)
			}
			b.Element(id, value)
		}
	}
	return nil
}

// jsonValue normalizes a value read back from a record's JSON to its value
// type: numbers become int, lists []string, places map[string]string.
func jsonValue(t registryclient.ValueType, v any) (any, error) {
	switch t {
	case registryclient.ValueInteger:
		return toInt(v)
	case registryclient.ValueCountries:
		return toStrings(v)
	case registryclient.ValuePlace:
		return toPlace(v)
	default:
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("not a string")
		}
		return s, nil
	}
}

func toInt(v any) (any, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case float64:
		return int(n), nil
	}
	return nil, fmt.Errorf("not a number")
}

func toStrings(v any) (any, error) {
	switch l := v.(type) {
	case []string:
		return l, nil
	case []any:
		out := make([]string, len(l))
		for i, x := range l {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("not a list of strings")
			}
			out[i] = s
		}
		return out, nil
	}
	return nil, fmt.Errorf("not a list")
}

func toPlace(v any) (any, error) {
	switch m := v.(type) {
	case map[string]string:
		return m, nil
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, x := range m {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("not a place")
			}
			out[k] = s
		}
		return out, nil
	}
	return nil, fmt.Errorf("not a place")
}
