package issuance

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// listEntries is the number of entries a status list token covers (2 bits each).
func listEntries(t *testing.T, token string) int {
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
	compressed, _ := base64.RawURLEncoding.DecodeString(claims.StatusList.Lst)
	r, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(r)
	return len(raw) * 4
}

func TestANewIndexRebuildsTheCachedStatusList(t *testing.T) {
	store := NewStore()
	s := NewService("https://issuer.test", newKey(t), session.NewStore(), store, store, nil,
		Credentials{Catalogue: pidCatalogue{}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}})
	for i := 0; i < 40; i++ {
		if _, err := store.AllocateIdx("rec-" + string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.GetStatusListToken(statusListID)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.GetStatusListToken(statusListID); again != first {
		t.Fatal("the token is not cached")
	}

	// An issued credential takes index 40, past what the cached token covers.
	if idx, _ := store.AllocateIdx("rec-new"); idx < int64(listEntries(t, first)) {
		t.Fatalf("index %d is already covered; the test needs one past the list", idx)
	}
	s.invalidateStatusListToken()
	rebuilt, _ := s.GetStatusListToken(statusListID)
	if rebuilt == first || listEntries(t, rebuilt) <= 40 {
		t.Fatalf("the rebuilt token covers %d entries, want more than 40", listEntries(t, rebuilt))
	}
}
