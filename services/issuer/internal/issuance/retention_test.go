package issuance

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/fikua/fikua-ohvea/services/issuer/db"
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

func TestPurgePostgres(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	conn, err := sql.Open("pgx", url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1) // the schema below belongs to this connection
	for _, q := range []string{`CREATE SCHEMA issuer_purge_test`, `SET search_path TO issuer_purge_test`, db.Schema} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _, _ = conn.Exec(`DROP SCHEMA issuer_purge_test CASCADE`) }()
	testPurge(t, NewPostgresStore(conn))
}

func testPurge(t *testing.T, s purgeStore) {
	t.Helper()
	const data = `{"given_name": "Test"}`
	create := func(status string) string {
		rec := s.Create("urn:eudi:pid:1", data, "", "")
		s.UpdateStatus(rec.ID, status)
		return rec.ID
	}
	issued, offer, failed := create(statusIssued), create(statusOfferCreated), create(statusOfferAccepted)
	for _, id := range []string{issued, failed} {
		if _, err := s.AllocateIdx(id); err != nil {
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

	start := time.Now()
	purgeAt(start)
	check("at once", data, data, data)
	purgeAt(start.Add(IssuedDataLimit - purgeInterval))
	check("after the issued limit", noData, data, data)
	purgeAt(start.Add(SubjectDataLimit - purgeInterval/2))
	check("after the subject data limit", noData, "deleted", noData)

	if _, _, ok := s.FindByRecordID(issued); !ok {
		t.Error("the issued credential lost its status list entry: it cannot be revoked")
	}
}
