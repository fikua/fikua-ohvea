package session

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
)

// Acceptance tests of issue #171: the verifier deletes the person's data
// from memory within 10 minutes. Time is the fake clock of testing/synctest.
// "Not in memory" is read from the maps: a Find method deletes an expired
// session by itself and would hide a missing deletion.

const retentionLimit = 10 * time.Minute

// retentionStore stores one new session with an entry in all three maps.
func retentionStore(t *testing.T, s *Store, id string) (kid string) {
	t.Helper()
	key, err := fikuacrypto.GenerateResponseEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	s.StoreVerification(VerificationSession{SessionID: id, State: "state-" + id, EncryptionKey: key, Status: "pending"})
	return key.KID()
}

// retentionWant checks how many sessions, states and keys are in memory.
func retentionWant(t *testing.T, s *Store, want int) {
	t.Helper()
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.verifications) != want || len(s.verificationIDByState) != want || len(s.verificationIDByEncKID) != want {
		t.Fatalf("in memory: %d sessions, %d states, %d encryption keys; want %d of each",
			len(s.verifications), len(s.verificationIDByState), len(s.verificationIDByEncKID), want)
	}
}

// Example 1: a verified session that nobody reads is not in memory 10
// minutes later.
func TestRetentionExample1VerifiedSessionIsGoneAfter10Minutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewStore()
		retentionStore(t, s, "verified")
		s.UpdateVerificationResult("verified", "verified",
			map[string]map[string]any{"pid": {"given_name": "Testperson"}}, "test-subject", "")
		retentionWant(t, s, 1)

		time.Sleep(retentionLimit)
		retentionWant(t, s, 0)
	})
}

// Example 4: a session that nobody completed is also deleted, whatever the
// step it stopped at.
func TestRetentionExample4UnfinishedSessionIsGoneAfter10Minutes(t *testing.T) {
	for _, status := range []string{"pending", "request_sent", "failed"} {
		t.Run(status, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := NewStore()
				retentionStore(t, s, "unfinished")
				switch status {
				case "request_sent":
					s.UpdateVerificationStatus("unfinished", status)
				case "failed":
					s.UpdateVerificationResult("unfinished", status, nil, "", "bad signature")
				}
				retentionWant(t, s, 1)

				time.Sleep(retentionLimit)
				retentionWant(t, s, 0)
			})
		})
	}
}

// Must never happen: a verification in progress is cut. People arrive every
// 30 seconds for 20 minutes, so deletions run all the time; every session
// younger than 5 minutes must still be there, by each of its three keys.
func TestRetentionNeverCutsAVerificationInProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const every = 30 * time.Second
		type person struct {
			id, kid string
			at      time.Time
		}
		s := NewStore()
		var people []person
		for i := range 40 {
			id := fmt.Sprintf("person-%d", i)
			people = append(people, person{id: id, kid: retentionStore(t, s, id), at: time.Now()})
			// One second before the next arrival: the oldest live session
			// is 4 minutes 59 seconds old.
			time.Sleep(every - time.Second)
			synctest.Wait()
			for _, p := range people {
				if time.Since(p.at) >= 5*time.Minute {
					continue
				}
				_, byID := s.FindVerification(p.id)
				_, byState := s.FindVerificationByState("state-" + p.id)
				_, byKID := s.FindVerificationByEncryptionKID(p.kid)
				if !byID || !byState || !byKID {
					t.Fatalf("%s was cut at %s: found by id %v, by state %v, by key %v",
						p.id, time.Since(p.at), byID, byState, byKID)
				}
			}
			time.Sleep(time.Second)
		}

		// The old ones, which nobody read after they expired, are gone.
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range people {
			if _, ok := s.verifications[p.id]; ok && time.Since(p.at) >= retentionLimit {
				t.Fatalf("%s is still in memory after %s", p.id, time.Since(p.at))
			}
		}
	})
}
