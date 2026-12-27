package issuance

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/fikua/fikua-ohvea/services/issuer/db"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

type purgeStore interface {
	RecordStore
	StatusListStore
}

// A purge runs every purgeInterval: the data must be gone before the limits
// that the privacy policy publishes.
func TestThePurgeKeepsThePublishedLimits(t *testing.T) {
	if issuedGrace+purgeInterval > IssuedDataLimit {
		t.Errorf("issued data can live %s, more than %s", issuedGrace+purgeInterval, IssuedDataLimit)
	}
	if issuedGrace <= oauth2.AccessTokenTTL {
		t.Errorf("the data goes (%s) while the access token is still valid (%s)", issuedGrace, oauth2.AccessTokenTTL)
	}
}

func TestPurgeInMemory(t *testing.T) { testPurge(t, NewStore()) }

func TestPurgePostgres(t *testing.T) { testPurge(t, NewPostgresStore(testDB(t, db.Schema))) }

// testDB is a database with only schema in it, or skips the test.
func testDB(t *testing.T, schema string) *sql.DB {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	conn, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxOpenConns(1) // the schema below belongs to this connection
	t.Cleanup(func() {
		_, _ = conn.Exec(`DROP SCHEMA IF EXISTS issuer_test CASCADE`)
		conn.Close()
	})
	for _, q := range []string{`DROP SCHEMA IF EXISTS issuer_test CASCADE`, `CREATE SCHEMA issuer_test`, `SET search_path TO issuer_test`, schema} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

func testPurge(t *testing.T, s purgeStore) {
	t.Helper()
	const data = `{"given_name": "Test"}`
	create := func(status string) string {
		rec := s.Create("urn:eudi:pid:1", data, "", "")
		s.UpdateStatus(rec.ID, status)
		return rec.ID
	}
	start := time.Now()
	issued, offer, failed := create(statusIssued), create(statusOfferCreated), create(statusOfferAccepted)
	for _, id := range []string{issued, failed} {
		if _, err := s.AllocateIdx(id, start.Add(claimset.DefaultValidity)); err != nil {
			t.Fatal(err)
		}
	}
	purgeAt := func(now time.Time) { purge(context.Background(), s, now) }
	dataOf := func(id string) string {
		rec, ok := s.FindByID(id)
		if !ok {
			return "deleted"
		}
		return rec.CredentialData
	}
	check := func(when, wantIssued, wantOffer, wantFailed string) {
		t.Helper()
		if a, b, c := dataOf(issued), dataOf(offer), dataOf(failed); a != wantIssued || b != wantOffer || c != wantFailed {
			t.Errorf("%s: issued %s, offer %s, failed %s", when, a, b, c)
		}
	}

	purgeAt(start)
	check("at once", data, data, data)
	purgeAt(start.Add(IssuedDataLimit - purgeInterval))
	check("after the issued limit", noData, data, data)
	purgeAt(start.Add(SubjectDataLimit - purgeInterval/2))
	check("after the subject data limit", noData, "deleted", noData)

	if _, ok := s.StatusOf(issued); !ok {
		t.Error("the issued credential lost its status list entry: it cannot be revoked")
	}
	purgeAt(start.Add(claimset.DefaultValidity + time.Minute))
	check("after the credential expired", "deleted", "deleted", "deleted")
}

// A credential without status (padró: it lasts hours) cannot be revoked: its
// record serves nothing after the first day.
func TestPurgeDeletesAnIssuedRecordWithoutStatusInMemory(t *testing.T) {
	testPurgeWithoutStatus(t, NewStore())
}

func TestPurgeDeletesAnIssuedRecordWithoutStatusPostgres(t *testing.T) {
	testPurgeWithoutStatus(t, NewPostgresStore(testDB(t, db.Schema)))
}

func testPurgeWithoutStatus(t *testing.T, s purgeStore) {
	t.Helper()
	start := time.Now()
	rec := s.Create("urn:fikua:padro:1", `{"given_name": "Test"}`, "", "")
	s.UpdateStatus(rec.ID, statusIssued)
	purge(context.Background(), s, start.Add(IssuedDataLimit))
	if _, ok := s.FindByID(rec.ID); !ok {
		t.Fatal("the record is deleted too early")
	}
	purge(context.Background(), s, start.Add(SubjectDataLimit))
	if _, ok := s.FindByID(rec.ID); ok {
		t.Error("the record is still there after a day")
	}
}

type countingPurger struct {
	calls chan time.Time
	err   error
}

func (p countingPurger) PurgeSubjectData(_ context.Context, _, createdBefore time.Time) (int64, error) {
	p.calls <- createdBefore
	return 1, p.err
}

func (countingPurger) PurgeReissueData(context.Context, time.Time) error              { return nil }
func (countingPurger) PurgeExpiredStatuses(context.Context, time.Time) (int64, error) { return 1, nil }

// The first purge runs at the start, and an error does not stop the loop.
func TestPurgeLoopPurgesAtOnceAndEndsWithItsContext(t *testing.T) {
	for _, err := range []error{nil, errors.New("database down")} {
		ctx, cancel := context.WithCancel(context.Background())
		p := countingPurger{calls: make(chan time.Time, 1), err: err}
		done := make(chan struct{})
		go func() { PurgeLoop(ctx, p); close(done) }()
		select {
		case before := <-p.calls:
			if age := time.Since(before); age > SubjectDataLimit || age < SubjectDataLimit-2*purgeInterval {
				t.Errorf("the purge covers data older than %s", age)
			}
		case <-time.After(time.Second):
			t.Fatal("no purge at the start")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("the loop did not end with its context")
		}
	}
}
