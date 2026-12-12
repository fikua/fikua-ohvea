package mdoc

import "github.com/fxamacker/cbor/v2"

// element is one claim to embed in an mdoc namespace: an identifier and the
// value as it is CBOR-encoded.
type element struct {
	identifier string
	value      any
}

// fullDate encodes a "YYYY-MM-DD" date as CBOR full-date (tag 1004,
// RFC 8943), as ISO 18013-5 and the PID rulebook require for dates.
func fullDate(date string) cbor.Tag {
	return cbor.Tag{Number: 1004, Content: date}
}

func (e element) cborValue() any { return e.value }
