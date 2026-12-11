package issuance

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAuthServerRecordsFindsByIssuerState(t *testing.T) {
	store := NewStore()
	rec := store.Create("urn:eudi:pid:1", "{}", "manual", "")
	store.UpdateIssuerState(rec.ID, "state-1")
	adapter := NewAuthServerRecords(store)

	id, found, err := adapter.FindByIssuerState(context.Background(), "state-1")
	if err != nil || !found || id != rec.ID {
		t.Fatalf("= %q, %v, %v", id, found, err)
	}
	if id, found, err := adapter.FindByIssuerState(context.Background(), "stale"); err != nil || found || id != "" {
		t.Fatalf("an unknown issuer_state is an ordinary miss, got %q, %v, %v", id, found, err)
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
