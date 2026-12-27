package issuance

import (
	"bytes"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/db"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
)

// An issued credential can be revoked until it expires, and its entry goes a
// day later. The expiry is the one in the credential itself.
func TestTheEntryLastsAsLongAsTheCredential(t *testing.T) {
	cred, s := issue(t, "attestation_status_list")
	store := s.statusList.(*Store)
	id := onlyRecord(t, store)
	exp, ok := sdjwtPayload(t, cred)["exp"].(float64)
	if !ok {
		t.Fatal("the credential has no exp")
	}
	expires := time.Unix(int64(exp), 0)
	for _, step := range []struct {
		when time.Time
		kept bool
	}{{expires.Add(-time.Minute), true}, {expires.Add(23 * time.Hour), true}, {expires.Add(25 * time.Hour), false}} {
		purge(t.Context(), store, step.when)
		_, entry := store.StatusOf(id)
		_, record := store.FindByID(id)
		if entry != step.kept || record != step.kept {
			t.Errorf("%v from the expiry: entry %v, record %v, want %v", step.when.Sub(expires), entry, record, step.kept)
		}
	}
}

func TestTheEntryFollowsTheValidityOfTheScheme(t *testing.T) {
	s, _ := statusService(t)
	store := s.statusList.(*Store)
	def := pidScheme()
	def.Rulebook.Revocation = "attestation_status_list"
	def.Rulebook.MaxValiditySeconds = 7200
	if _, err := s.allocateStatus(def, "rec"); err != nil {
		t.Fatal(err)
	}
	for after, want := range map[time.Duration]int64{claimset.Validity(def) + 23*time.Hour: 0, claimset.Validity(def) + 25*time.Hour: 1} {
		if n := countExpired(store, time.Now().Add(after)); n != want {
			t.Errorf("after %v: %d entries can go, want %d", after, n, want)
		}
	}
}

func onlyRecord(t *testing.T, s *Store) (id string) {
	t.Helper()
	if len(s.records) != 1 {
		t.Fatalf("%d records", len(s.records))
	}
	for id = range s.records {
		break
	}
	return id
}

func countExpired(s *Store, now time.Time) (n int64) {
	for _, e := range s.statusByIdx {
		if e.expires.Before(now) {
			n++
		}
	}
	return n
}

// The same token asks again after the revocation: no credential, and the list
// that is served has every entry of the record as invalid.
func TestARevokedRecordGivesNoOtherCredential(t *testing.T) {
	_, s := issue(t, "attestation_status_list")
	store := s.statusList.(*Store)
	id := onlyRecord(t, store)
	valid, err := s.GetStatusListToken(statusListID)
	if err != nil {
		t.Fatal(err)
	}
	validCWT, err := s.GetStatusListCWT(statusListID)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.GetStatusListCWT(statusListID); !bytes.Equal(again, validCWT) {
		t.Error("the list is signed for each request")
	}
	if err := s.RevokeCredential(id); err != nil {
		t.Fatal(err)
	}
	revoked, _ := s.GetStatusListToken(statusListID)
	if listOf(t, revoked) == listOf(t, valid) {
		t.Fatal("the revocation is not in the list")
	}
	if cwt, _ := s.GetStatusListCWT(statusListID); bytes.Equal(cwt, validCWT) {
		t.Fatal("the revocation is not in the list for mdoc")
	}
	def := pidScheme()
	def.Rulebook.Revocation = "attestation_status_list"
	if _, err := s.allocateStatus(def, id); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("error = %v, want a refusal", err)
	}
	if again, _ := s.GetStatusListToken(statusListID); listOf(t, again) == listOf(t, revoked) {
		t.Error("the list served is older than the last entry")
	}
}

// Two records can draw the same index: the second one gets another.
func TestATakenIndexIsNotUsedTwice(t *testing.T) {
	draws := func() func() (int64, error) {
		next := []int64{firstIdx, firstIdx, firstIdx + 1}
		return func() (int64, error) { idx := next[0]; next = next[1:]; return idx, nil }
	}
	run := func(t *testing.T, s purgeStore) {
		a, b := s.Create("urn:eudi:pid:1", "", "", "").ID, s.Create("urn:eudi:pid:1", "", "", "").ID
		first, err1 := s.AllocateIdx(a, time.Now().Add(time.Hour))
		second, err2 := s.AllocateIdx(b, time.Now().Add(time.Hour))
		if err1 != nil || err2 != nil || first != firstIdx || second != firstIdx+1 {
			t.Errorf("%d %v, %d %v", first, err1, second, err2)
		}
	}
	t.Run("memory", func(t *testing.T) { s := NewStore(); s.newIdx = draws(); run(t, s) })
	t.Run("postgres", func(t *testing.T) {
		s := NewPostgresStore(testDB(t, db.Schema))
		s.newIdx = draws()
		run(t, s)
	})
}

// The purge in memory keeps a record that has another live entry.
func TestThePurgeKeepsARecordWithALiveEntry(t *testing.T) {
	run := func(t *testing.T, s purgeStore) {
		id := s.Create("urn:eudi:pid:1", "", "", "").ID
		for _, d := range []time.Duration{time.Hour, 48 * time.Hour} {
			if _, err := s.AllocateIdx(id, time.Now().Add(d)); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.PurgeExpiredStatuses(t.Context(), time.Now().Add(24*time.Hour)); n != 1 || err != nil {
			t.Fatalf("purged %d, %v", n, err)
		}
		if _, ok := s.FindByID(id); !ok || !s.SetStatus(id, StatusInvalid) {
			t.Error("the live credential cannot be revoked any more")
		}
	}
	t.Run("memory", func(t *testing.T) { run(t, NewStore()) })
	t.Run("postgres", func(t *testing.T) { run(t, NewPostgresStore(testDB(t, db.Schema))) })
}

// A revocation while another credential of the record gets its entry: one waits
// for the other, and no entry stays valid.
func TestARevocationAndAnAllocationAtTheSameTime(t *testing.T) {
	testDB(t, db.Schema)
	// testDB has one connection, and here two are needed.
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", "issuer_test")
	u.RawQuery = q.Encode()
	conn, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s := NewPostgresStore(conn)
	id := s.Create("urn:eudi:pid:1", "", "", "").ID
	if _, err := s.AllocateIdx(id, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The insert takes a while: the revocation arrives in the middle.
	if _, err := conn.Exec(`
		CREATE FUNCTION wait_a_bit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$;
		CREATE TRIGGER slow AFTER INSERT ON status_list_entries FOR EACH ROW EXECUTE FUNCTION wait_a_bit()`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := s.AllocateIdx(id, time.Now().Add(time.Hour)); err != nil {
			t.Error(err)
		}
	})
	time.Sleep(100 * time.Millisecond)
	if !s.SetStatus(id, StatusInvalid) {
		t.Error("not revoked")
	}
	wg.Wait()
	entries, err := s.AllEntries()
	if err != nil || len(entries) != 2 {
		t.Fatalf("%v, %v", entries, err)
	}
	for idx, status := range entries {
		if status != StatusInvalid {
			t.Errorf("the entry %d stays valid", idx)
		}
	}
}
