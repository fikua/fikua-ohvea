package issuer

import (
	"errors"
	"testing"
)

func TestOneLineRemovesLineBreaks(t *testing.T) {
	got := oneLine(errors.New("signing: 400\r\n{\"error\":\"x\"}\nforged entry"))
	if got != `signing: 400  {"error":"x"} forged entry` {
		t.Fatalf("got %q", got)
	}
}
