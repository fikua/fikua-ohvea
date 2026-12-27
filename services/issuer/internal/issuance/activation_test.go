package issuance

import (
	"context"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/db"
)

func TestActivationInMemory(t *testing.T) { testActivation(t, NewStore()) }

func TestActivationPostgres(t *testing.T) { testActivation(t, NewPostgresStore(testDB(t, db.Schema))) }

func testActivation(t *testing.T, s purgeStore) {
	t.Helper()
	ctx, records := context.Background(), NewAuthServerRecords(s)
	offer := func() string {
		id := s.Create("urn:eudi:pid:1", "", "", "").ID
		s.UpdateStatus(id, statusOfferCreated)
		if err := s.SetActivation(ctx, id, activationHash(id, "11112222")); err != nil {
			t.Fatal(err)
		}
		return id
	}
	try := func(id, code string) (bool, int) {
		t.Helper()
		ok, left, err := records.CheckActivation(ctx, id, code)
		if err != nil {
			t.Fatal(err)
		}
		return ok, left
	}

	id := offer()
	if ok, left := try(id, "wrong"); ok || left != 4 {
		t.Errorf("a wrong code: %v, %d", ok, left)
	}
	if ok, _ := try(id, "11112222"); !ok {
		t.Error("the right code was refused")
	}

	id = offer()
	for left := ActivationTries - 1; left >= 0; left-- {
		if ok, got := try(id, "00000000"); ok || got != left {
			t.Errorf("%v, %d left, want %d", ok, got, left)
		}
	}
	if ok, _ := try(id, "11112222"); ok {
		t.Error("the right code opens an offer with no tries left")
	}
	if rec, _ := s.FindByID(id); rec.Status != statusOfferRejected {
		t.Errorf("the offer is %s", rec.Status)
	}

	// An offer of the earlier version has no code.
	old := s.Create("urn:eudi:pid:1", "", "", "").ID
	if ok, _ := try(old, ""); !ok {
		t.Error("an offer without code was refused")
	}
}
