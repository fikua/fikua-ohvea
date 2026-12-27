package sdjwtverify

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
)

// Names that RFC 9901 keeps for itself, never the name of a claim.
const (
	sdKey      = "_sd"
	elementKey = "..."
	sdAlgKey   = "_sd_alg"
)

// neverDisclosed are the top-level claims an issuer always leaves visible,
// with all they contain (SD-JWT VC draft 28 §2.2.2.3), plus _sd_alg.
var neverDisclosed = []string{"iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status", sdAlgKey}

// disclosure is one decoded SD-JWT disclosure: [salt, name, value] for a
// claim of an object, [salt, value] for an element of an array (RFC 9901
// §4.2). digest is computed over the base64url string as it came:
// re-encoding it would change the digest.
type disclosure struct {
	digest  string
	name    string
	value   any
	element bool
	used    bool
}

func parseDisclosure(encoded string) (*disclosure, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return nil, failf("malformed disclosure: not base64url")
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil, failf("malformed disclosure: not a JSON array")
	}
	if len(arr) != 2 && len(arr) != 3 {
		return nil, failf("a disclosure must have 2 or 3 elements, got %d", len(arr))
	}
	if _, ok := arr[0].(string); !ok {
		return nil, failf("disclosure salt is not a string")
	}
	sum := sha256.Sum256([]byte(encoded))
	d := &disclosure{
		digest:  base64.RawURLEncoding.EncodeToString(sum[:]),
		value:   arr[len(arr)-1],
		element: len(arr) == 2,
	}
	if !d.element {
		name, ok := arr[1].(string)
		if !ok {
			return nil, failf("disclosure claim name is not a string")
		}
		d.name = name
	}
	return d, nil
}

// processor puts the disclosures in the place of their digests.
type processor struct {
	disclosures map[string]*disclosure
	seen        map[string]struct{} // every digest found in the credential
}

// processPayload returns the Processed SD-JWT Payload (RFC 9901 §7.1): the
// claims the issuer signed that are visible or disclosed, with their
// structure. It refuses a disclosure the issuer did not commit to, wherever
// its digest should be.
func processPayload(payload map[string]any, disclosures []*disclosure) (map[string]any, error) {
	if alg, ok := payload[sdAlgKey]; ok && alg != "sha-256" {
		return nil, failf("the hash algorithm in _sd_alg is not supported")
	}

	p := processor{disclosures: make(map[string]*disclosure, len(disclosures)), seen: map[string]struct{}{}}
	for _, d := range disclosures {
		if _, ok := p.disclosures[d.digest]; ok {
			return nil, failf("the same disclosure comes twice")
		}
		p.disclosures[d.digest] = d
	}

	selective, always := map[string]any{}, map[string]any{}
	for name, value := range payload {
		if slices.Contains(neverDisclosed, name) {
			// Not processed: a disclosure in here stays unused, and is
			// refused below.
			always[name] = value
		} else {
			selective[name] = value
		}
	}
	claims, err := p.object(selective)
	if err != nil {
		return nil, err
	}
	for _, name := range neverDisclosed {
		if _, ok := claims[name]; ok {
			return nil, failf("the claim %q cannot come in a disclosure", name)
		}
	}
	for name, value := range always {
		if name != sdAlgKey {
			claims[name] = value
		}
	}
	for _, d := range disclosures {
		if !d.used {
			return nil, failf("a disclosure is not part of the credential the issuer signed")
		}
	}
	return claims, nil
}

func (p *processor) value(v any) (any, error) {
	switch v := v.(type) {
	case map[string]any:
		return p.object(v)
	case []any:
		return p.array(v)
	}
	return v, nil
}

func (p *processor) object(in map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(in))
	for name, v := range in {
		if name == sdKey {
			continue
		}
		if name == elementKey {
			return nil, failf("the name %q is reserved", name)
		}
		value, err := p.value(v)
		if err != nil {
			return nil, err
		}
		out[name] = value
	}

	sd, ok := in[sdKey]
	if !ok {
		return out, nil
	}
	digests, ok := sd.([]any)
	if !ok {
		return nil, failf("_sd is not an array")
	}
	for _, digest := range digests {
		d, err := p.find(digest)
		if err != nil {
			return nil, err
		}
		if d == nil {
			continue
		}
		if d.element {
			return nil, failf("the disclosure of an array element is in the place of a claim")
		}
		if d.name == sdKey || d.name == elementKey {
			return nil, failf("the name %q is reserved", d.name)
		}
		if _, ok := out[d.name]; ok {
			return nil, failf("the claim %q comes twice", d.name)
		}
		if out[d.name], err = p.value(d.value); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (p *processor) array(in []any) ([]any, error) {
	out := make([]any, 0, len(in))
	for _, v := range in {
		if element, ok := v.(map[string]any); ok && len(element) == 1 && element[elementKey] != nil {
			d, err := p.find(element[elementKey])
			if err != nil {
				return nil, err
			}
			if d == nil {
				continue
			}
			if !d.element {
				return nil, failf("the disclosure of a claim is in the place of an array element")
			}
			v = d.value
		}
		value, err := p.value(v)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, nil
}

// find returns the disclosure of digest, or nil when the holder did not send
// it (or it is a decoy). A digest can be in a credential only once.
func (p *processor) find(digest any) (*disclosure, error) {
	s, ok := digest.(string)
	if !ok {
		return nil, failf("a digest is not a string")
	}
	if _, ok := p.seen[s]; ok {
		return nil, failf("a digest is in the credential twice")
	}
	p.seen[s] = struct{}{}
	d := p.disclosures[s]
	if d != nil {
		d.used = true
	}
	return d, nil
}

// Select returns the part of claims that paths ask for, with its structure,
// and refuses a presentation where one is missing. An object or an array with
// nothing in it counts as missing: the holder kept all its content.
func Select(claims map[string]any, paths [][]string) (map[string]any, error) {
	selected, missing := project(claims, paths, "")
	if len(missing) > 0 {
		return nil, failf("the presentation does not have the requested claims: %s", strings.Join(missing, ", "))
	}
	return selected, nil
}

func project(claims map[string]any, paths [][]string, prefix string) (selected map[string]any, missing []string) {
	selected = map[string]any{}
	whole := map[string]bool{}
	inside := map[string][][]string{}
	var order []string
	for _, path := range paths {
		if len(path) == 0 {
			continue
		}
		name := path[0]
		if !slices.Contains(order, name) {
			order = append(order, name)
		}
		if len(path) == 1 {
			whole[name] = true
		} else {
			inside[name] = append(inside[name], path[1:])
		}
	}
	for _, name := range order {
		value, ok := claims[name]
		object, isObject := value.(map[string]any)
		array, isArray := value.([]any)
		empty := !ok || isObject && len(object) == 0 || isArray && len(array) == 0

		// Also when the whole object is asked for: each path has to be there.
		part, missingInside := map[string]any(nil), []string(nil)
		if len(inside[name]) > 0 {
			part, missingInside = project(object, inside[name], prefix+name+".")
			missing = append(missing, missingInside...)
		}
		switch {
		case !whole[name]:
			selected[name] = part
		case empty:
			missing = append(missing, prefix+name)
		default:
			selected[name] = value
		}
	}
	return selected, missing
}
