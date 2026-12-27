package verifier

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Acceptance tests of issue #171, with the real presentation flow
// (CreateSession, HandleResponse, GetResult) and the fake clock of
// testing/synctest.

const retentionName = "Testperson-Retention"

// retentionStrings returns every string and byte slice reachable from v,
// exported or not, map keys included.
func retentionStrings(v reflect.Value, seen map[uintptr]bool) []string {
	var out []string
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return nil
		}
		seen[v.Pointer()] = true
		return retentionStrings(v.Elem(), seen)
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return retentionStrings(v.Elem(), seen)
	case reflect.Struct:
		for i := range v.NumField() {
			out = append(out, retentionStrings(v.Field(i), seen)...)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			out = append(out, retentionStrings(it.Key(), seen)...)
			out = append(out, retentionStrings(it.Value(), seen)...)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return []string{string(v.Bytes())}
		}
		for i := range v.Len() {
			out = append(out, retentionStrings(v.Index(i), seen)...)
		}
	}
	return out
}

// retentionMemory is everything the session store of svc holds, as text.
func retentionMemory(svc *Service) string {
	synctest.Wait()
	// Looking up an unknown id only takes and releases the store's lock.
	// Before and after the read, it orders the read with the deletions for
	// the race detector.
	svc.sessions.FindVerification("no-such-session")
	defer svc.sessions.FindVerification("no-such-session")
	return strings.Join(retentionStrings(reflect.ValueOf(svc.sessions), map[uintptr]bool{}), "\n")
}

// retentionPresentation is a wallet's answer to a new session.
func retentionPresentation(t *testing.T, svc *Service, badNonce string) (CreateSessionResult, string) {
	t.Helper()
	holderPriv, holderPub := testHolderKey(t)
	created, nonce := createSingleCredentialSession(t, svc)
	return created, buildSDJWTPresentation(t, newTestIssuerKey(t), sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": retentionName},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
		badKBJWTNonce:   badNonce,
	})
}

func retentionPresent(t *testing.T, svc *Service, state, presentation, wantStatus string) Result {
	t.Helper()
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: state})
	if err != nil {
		t.Fatalf("HandleResponse: %v", err)
	}
	if result.Status != wantStatus {
		t.Fatalf("HandleResponse = %+v, want status %q", result, wantStatus)
	}
	return result
}

// Example 1: the data of a real, correct verification that nobody reads is
// not in memory 10 minutes later.
func TestRetentionExample1VerifiedDataIsGoneAfter10Minutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newTestService(t)
		created, presentation := retentionPresentation(t, svc, "")
		retentionPresent(t, svc, created.State, presentation, StatusSuccess)
		if !strings.Contains(retentionMemory(svc), retentionName) {
			t.Fatal("the verified name is not in memory right after the verification: this test would prove nothing")
		}

		time.Sleep(10 * time.Minute)
		memory := retentionMemory(svc)
		if strings.Contains(memory, retentionName) {
			t.Error("the person's name is still in memory after 10 minutes")
		}
		if strings.Contains(memory, created.SessionID) {
			t.Error("the session is still in memory after 10 minutes")
		}
	})
}

// Example 2: the presented credential is not kept with the result, for a
// verified and for a failed presentation. The search covers the whole store,
// for the token and for each of its parts.
func TestRetentionExample2PresentedCredentialIsNotStored(t *testing.T) {
	for name, tc := range map[string]struct{ badNonce, result, stored string }{
		"verified": {"", StatusSuccess, "verified"},
		"failed":   {"another-nonce", StatusError, "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc := newTestService(t)
				created, presentation := retentionPresentation(t, svc, tc.badNonce)
				retentionPresent(t, svc, created.State, presentation, tc.result)

				v, ok := svc.sessions.FindVerification(created.SessionID)
				if !ok || v.Status != tc.stored {
					t.Fatalf("stored result: found %v, status %q, want %q", ok, v.Status, tc.stored)
				}
				memory := retentionMemory(svc)
				if !strings.Contains(memory, created.SessionID) {
					t.Fatal("the search does not see the stored session")
				}
				parts := strings.Split(presentation, "~")
				if len(parts) != 3 {
					t.Fatalf("presentation has %d parts, want issuer JWT, one disclosure and key binding JWT", len(parts))
				}
				for i, part := range parts {
					if strings.Contains(memory, part) {
						t.Errorf("part %d of the presented credential is stored", i)
					}
				}
			})
		})
	}
}

// Example 3: a session of 4 minutes survives the clean-up and the person can
// finish. An older session, left by somebody else, proves that the clean-up
// did run.
func TestRetentionExample3SessionOf4MinutesCanFinish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newTestService(t)
		old, err := svc.CreateSession(context.Background(), CreateSessionRequest{Credentials: singleCredentialRequest()})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(6 * time.Minute)
		created, presentation := retentionPresentation(t, svc, "")
		time.Sleep(4 * time.Minute)

		if strings.Contains(retentionMemory(svc), old.SessionID) {
			t.Error("the clean-up did not run: the session of 10 minutes is still in memory")
		}
		retentionPresent(t, svc, created.State, presentation, StatusSuccess)
		got, err := svc.GetResult(created.SessionID, created.ResultToken)
		if err != nil {
			t.Fatalf("GetResult: %v", err)
		}
		if got.Status != StatusSuccess || got.Claims["given_name"] != retentionName {
			t.Fatalf("result = %+v, want success with the presented name", got)
		}
	})
}

// Must never happen: personal data in the logs, from the presentation to the
// deletion, for a verified and for a failed one.
func TestRetentionNeverLogsPersonalData(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	synctest.Test(t, func(t *testing.T) {
		svc := newTestService(t)
		forbidden := []string{retentionName}
		for _, tc := range []struct{ badNonce, result string }{{"", StatusSuccess}, {"another-nonce", StatusError}} {
			created, presentation := retentionPresentation(t, svc, tc.badNonce)
			retentionPresent(t, svc, created.State, presentation, tc.result)
			forbidden = append(forbidden, strings.Split(presentation, "~")...)
			if v, _ := svc.sessions.FindVerification(created.SessionID); v.SubjectID != "" {
				forbidden = append(forbidden, v.SubjectID)
			}
		}
		if len(forbidden) != 8 {
			t.Fatalf("%d values to search for, want 8 (name, 2 x 3 token parts, 1 subject)", len(forbidden))
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()

		slog.Debug("capture-check")
		if !strings.Contains(logs.String(), "capture-check") {
			t.Fatal("the logs are not captured")
		}
		for _, value := range forbidden {
			if strings.Contains(logs.String(), value) {
				t.Errorf("the logs contain %q", value)
			}
		}
	})
}
