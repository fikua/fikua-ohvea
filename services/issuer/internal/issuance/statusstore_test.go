package issuance

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/db"
)

func TestStatusesInMemory(t *testing.T) { testStatuses(t, NewStore()) }

func TestStatusesPostgres(t *testing.T) {
	testStatuses(t, NewPostgresStore(testDB(t, db.Schema)))
}

func testStatuses(t *testing.T, s purgeStore) {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	allocate := func(record string) int64 {
		t.Helper()
		idx, err := s.AllocateIdx(record, expires)
		if err != nil {
			t.Fatal(err)
		}
		if idx < 0 || idx >= StatusListSize {
			t.Fatalf("index %d is out of the list", idx)
		}
		return idx
	}
	person := s.Create("urn:eudi:pid:1", "", "", "").ID
	other := s.Create("urn:eudi:pid:1", "", "", "").ID
	if _, ok := s.StatusOf(person); ok || s.SetStatus(person, StatusInvalid) {
		t.Error("a record without credentials has a status")
	}

	// The two formats of one record do not share the index.
	idxs := []int64{allocate(person), allocate(person), allocate(other)}
	if idxs[0] == idxs[1] {
		t.Error("two credentials of a record share the index")
	}
	if !s.SetStatus(person, StatusInvalid) {
		t.Fatal("not revoked")
	}
	// A retry after the revocation does not give a valid credential.
	idxs = append(idxs, allocate(person))
	entries, err := s.AllEntries()
	if err != nil {
		t.Fatal(err)
	}
	var got []uint8
	for _, idx := range idxs {
		got = append(got, entries[idx])
	}
	if want := []uint8{StatusInvalid, StatusInvalid, StatusValid, StatusInvalid}; !slices.Equal(got, want) || len(entries) != 4 {
		t.Errorf("statuses %v, want %v; %d entries", got, want, len(entries))
	}
	if v, ok := s.StatusOf(person); !ok || v != StatusInvalid {
		t.Errorf("status of the record = %d, %v", v, ok)
	}
}

// Consecutive credentials do not get consecutive indexes.
func TestIndexesAreRandom(t *testing.T) {
	s := NewStore()
	var idxs []int64
	for range 20 {
		idx, err := s.AllocateIdx("rec", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		idxs = append(idxs, idx)
	}
	if slices.IsSorted(idxs) || slices.Max(idxs) < 1000 {
		t.Errorf("indexes %v", idxs)
	}
}

// The database of 0.1.26 keeps its credentials, and that version can start
// again on the new one.
func TestTheSchemaOfTheEarlierVersion(t *testing.T) {
	old, err := os.ReadFile("testdata/schema-0.1.26.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn := testDB(t, string(old))
	if _, err := conn.Exec(`
		INSERT INTO issuance_records (id, credential_type, status) VALUES ('a', 'urn:eudi:pid:1', 'credential_issued');
		INSERT INTO status_list_entries (idx, issuance_record_id, status) VALUES (7, 'a', 1)`); err != nil {
		t.Fatal(err)
	}
	for _, schema := range []string{db.Schema, db.Schema} {
		if _, err := conn.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	s := NewPostgresStore(conn)
	if _, err := s.AllocateIdx("a", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	entries, err := s.AllEntries()
	if err != nil || len(entries) != 2 || entries[7] != StatusInvalid {
		t.Errorf("entries %v, %v", entries, err)
	}
	if n, err := s.PurgeExpiredStatuses(t.Context(), time.Now().Add(366*24*time.Hour)); err != nil || n != 1 {
		t.Errorf("purged %d, %v; the credential of the earlier version may still be valid", n, err)
	}
	// The other entry of the record is alive: the record stays, to revoke it.
	if _, ok := s.FindByID("a"); !ok {
		t.Error("the record was deleted: its credential cannot be revoked")
	}
	if _, err := conn.Exec(string(old)); err != nil {
		t.Errorf("the earlier version does not start: %v", err)
	}
}
