package issuance

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

// listOf is the compressed list of a status list token.
func listOf(t *testing.T, token string) string {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		StatusList struct {
			Lst string `json:"lst"`
		} `json:"status_list"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.StatusList.Lst
}

// listEntries is the number of entries a status list token covers (2 bits each).
func listEntries(t *testing.T, token string) int {
	t.Helper()
	compressed, _ := base64.RawURLEncoding.DecodeString(listOf(t, token))
	r, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(r)
	return len(raw) * 4
}

func TestTheStatusListSaysNothingOfHowManyCredentialsThereAre(t *testing.T) {
	s, store := statusService(t)
	empty, err := s.GetStatusListToken(statusListID)
	if err != nil {
		t.Fatal(err)
	}
	if n := listEntries(t, empty); n != StatusListSize {
		t.Errorf("an empty list covers %d entries, want %d", n, StatusListSize)
	}
	for range 40 {
		if _, err := store.AllocateIdx("rec", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	s.invalidateStatusListToken()
	if used, _ := s.GetStatusListToken(statusListID); listOf(t, used) != listOf(t, empty) {
		t.Error("the list changes when credentials are issued")
	}
	if len(empty) > 4096 {
		t.Errorf("the token takes %d bytes", len(empty))
	}
}
