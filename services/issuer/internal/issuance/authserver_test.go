package issuance

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

func TestAuthServerRecordsOfferHasOneAnswer(t *testing.T) {
	ctx := context.Background()
	for _, accepted := range []bool{true, false} {
		store := NewStore()
		rec := store.Create("urn:eudi:pid:1", "{}", "manual", "")
		store.UpdateIssuerState(rec.ID, "state-1")
		store.UpdateStatus(rec.ID, statusOfferCreated)
		adapter := NewAuthServerRecords(store)

		offer, found, err := adapter.FindOffer(ctx, "state-1")
		if err != nil || !found || !offer.Open || offer.RecordID != rec.ID || offer.CredentialType != "urn:eudi:pid:1" {
			t.Fatalf("= %+v, %v, %v", offer, found, err)
		}
		if ok, err := adapter.CloseOffer(ctx, rec.ID, accepted); err != nil || !ok {
			t.Fatalf("first answer = %v, %v", ok, err)
		}
		if ok, err := adapter.CloseOffer(ctx, rec.ID, true); err != nil || ok {
			t.Fatalf("second answer = %v, %v", ok, err)
		}
		if offer, _, _ := adapter.FindOffer(ctx, "state-1"); offer.Open {
			t.Error("an answered offer must not be open")
		}
		want := map[bool]string{true: statusOfferAccepted, false: statusOfferRejected}[accepted]
		if got, _ := store.FindByID(rec.ID); got.Status != want {
			t.Errorf("status = %q, want %q", got.Status, want)
		}
	}
}

func TestAuthServerRecordsOfferExpires(t *testing.T) {
	ctx := context.Background()
	store := NewStore()
	rec := store.Create("urn:eudi:pid:1", "{}", "manual", "")
	store.UpdateIssuerState(rec.ID, "state-1")
	store.UpdateStatus(rec.ID, statusOfferCreated)
	aged := store.records[rec.ID]
	aged.CreatedAt = time.Now().Add(-session.CredentialOfferTTL - time.Second)
	store.records[rec.ID] = aged
	adapter := NewAuthServerRecords(store)

	if offer, found, err := adapter.FindOffer(ctx, "state-1"); err != nil || !found || offer.Open {
		t.Fatalf("expired offer = %+v, %v, %v", offer, found, err)
	}
	if ok, _ := adapter.CloseOffer(ctx, rec.ID, true); ok {
		t.Error("an expired offer must not be accepted")
	}
}

func TestAuthServerRecordsUnknownIssuerState(t *testing.T) {
	adapter := NewAuthServerRecords(NewStore())
	if offer, found, err := adapter.FindOffer(context.Background(), "stale"); err != nil || found || offer.RecordID != "" {
		t.Fatalf("an unknown issuer_state is an ordinary miss, got %+v, %v, %v", offer, found, err)
	}
}

func TestAuthServerRecordsCreatesARecordWithTheCollectedData(t *testing.T) {
	store := NewStore()
	adapter := NewAuthServerRecords(store)

	id, err := adapter.CreateRecord(context.Background(), "urn:eudi:pid:1", map[string]any{"given_name": "Ada"}, "manual", "ref-1")
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := store.FindByID(id)
	if !ok || rec.CredentialType != "urn:eudi:pid:1" || rec.SourceType != "manual" || rec.SourceRef != "ref-1" {
		t.Fatalf("unexpected record %+v (found %v)", rec, ok)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(rec.CredentialData), &data); err != nil || data["given_name"] != "Ada" {
		t.Errorf("credential data %q (%v)", rec.CredentialData, err)
	}
}

func TestAuthServerRecordsDefaultsNilDataToAnEmptyObject(t *testing.T) {
	store := NewStore()
	id, err := NewAuthServerRecords(store).CreateRecord(context.Background(), "urn:eudi:pid:1", nil, "manual", "")
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := store.FindByID(id); rec.CredentialData != "{}" {
		t.Errorf("credential data = %q, want {}", rec.CredentialData)
	}
}

func TestAuthServerRecordsReportsUnmarshalableData(t *testing.T) {
	_, err := NewAuthServerRecords(NewStore()).CreateRecord(context.Background(), "t", map[string]any{"bad": make(chan int)}, "manual", "")
	if err == nil {
		t.Fatal("data that cannot be JSON-encoded must be an error")
	}
}
