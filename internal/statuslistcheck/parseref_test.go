package statuslistcheck

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The status of an SD-JWT VC comes in JSON, and the one of an mdoc in CBOR.
func TestParseRefReadsJSONAndCBOR(t *testing.T) {
	const uri = "https://status.example.com/1"
	list := func(idx any) map[string]any {
		return map[string]any{"status_list": map[string]any{"idx": idx, "uri": uri}}
	}
	encoded, err := cbor.Marshal(uint64(7))
	if err != nil {
		t.Fatal(err)
	}
	var fromCBOR any
	if err := cbor.Unmarshal(encoded, &fromCBOR); err != nil {
		t.Fatal(err)
	}
	var fromJSON map[string]any
	if err := json.Unmarshal([]byte(`{"status_list":{"idx":7,"uri":"`+uri+`"}}`), &fromJSON); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]map[string]any{"CBOR": list(fromCBOR), "JSON": fromJSON} {
		if ref, ok := ParseRef(status); !ok || ref != (StatusListRef{Idx: 7, URI: uri}) {
			t.Errorf("%s: %+v, %v", name, ref, ok)
		}
	}
	for name, status := range map[string]map[string]any{
		"no index": {"status_list": map[string]any{"uri": uri}}, "a text": list("7"),
		"too large": list(uint64(math.MaxUint64)), "nothing": nil,
	} {
		if ref, ok := ParseRef(status); ok {
			t.Errorf("%s: %+v, want none", name, ref)
		}
	}
}
