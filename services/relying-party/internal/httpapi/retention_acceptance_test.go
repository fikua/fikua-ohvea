package httpapi_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// Acceptance tests of issue #171 at the HTTP API. The requests go to the
// router without a socket: a network connection stops the fake clock of
// testing/synctest.

func retentionAPI(t *testing.T) (http.Handler, *session.Store) {
	t.Helper()
	sessions := session.NewStore()
	service := verifier.NewService(testBaseURL, fikuacrypto.NewTestRequestSigningKey(t), sessions, verifier.ResponseModeDirectPost, nil)
	mux := http.NewServeMux()
	httpapi.NewHandler(service).Routes(mux)
	return mux, sessions
}

func retentionDo(api http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec
}

func retentionCreate(t *testing.T, api http.Handler) map[string]string {
	t.Helper()
	rec := retentionDo(api, httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", strings.NewReader(`{}`)))
	var created map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s (%v)", rec.Code, rec.Body, err)
	}
	return created
}

func retentionResult(api http.Handler, id, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/oid4vp/v1/result/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return retentionDo(api, req)
}

// Example 6: the result of a deleted session is answered as an expired or
// unknown one is today: 404 not_found.
func TestRetentionExample6DeletedSessionAnswersLikeAnExpiredOne(t *testing.T) {
	const wantBody = `{"error":"not_found","error_description":"Session not found"}` + "\n"

	synctest.Test(t, func(t *testing.T) {
		api, sessions := retentionAPI(t)
		created := retentionCreate(t, api)
		id, token := created["session_id"], created["result_token"]
		sessions.UpdateVerificationResult(id, "verified",
			map[string]map[string]any{"requested_credential": {"given_name": "Testperson"}}, "test-subject", "")
		if rec := retentionResult(api, id, token); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Testperson") {
			t.Fatalf("result before the deletion = %d %s", rec.Code, rec.Body)
		}

		time.Sleep(10 * time.Minute)
		synctest.Wait()
		// The length only, by reflection: finding the session would delete
		// it. Looking up an unknown id only takes and releases the store's
		// lock, so the race detector sees a deletion as finished.
		sessions.FindVerification("no-such-session")
		if n := reflect.ValueOf(sessions).Elem().FieldByName("verifications").Len(); n != 0 {
			t.Errorf("%d sessions still in memory after 10 minutes: the session is not deleted, only expired", n)
		}

		for name, rec := range map[string]*httptest.ResponseRecorder{
			"deleted session": retentionResult(api, id, token),
			"unknown session": retentionResult(api, "does-not-exist", token),
		} {
			if rec.Code != http.StatusNotFound || rec.Body.String() != wantBody || rec.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s = %d %s %q, want 404 application/json %q", name, rec.Code, rec.Header().Get("Content-Type"), rec.Body, wantBody)
			}
		}
	})
}

// Must never happen: personal data in the logs. The API logs a rejected
// presentation; the line must not carry what the wallet sent.
func TestRetentionNeverLogsPersonalDataOfARejectedPresentation(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	synctest.Test(t, func(t *testing.T) {
		api, _ := retentionAPI(t)
		created := retentionCreate(t, api)
		form := url.Values{"state": {created["state"]}, "vp_token": {"Testperson-Retention~Testperson-Retention~"}}
		req := httptest.NewRequest(http.MethodPost, "/oid4vp/v1/response", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if rec := retentionDo(api, req); rec.Code != http.StatusBadRequest {
			t.Fatalf("response = %d %s, want 400", rec.Code, rec.Body)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()

		// Writing a line takes the log handler's lock before the read.
		slog.Debug("capture-check")
		if !strings.Contains(logs.String(), "rejected") {
			t.Fatalf("the rejection is not in the captured logs: %q", logs.String())
		}
		if strings.Contains(logs.String(), "Testperson") {
			t.Errorf("the logs contain personal data: %s", logs.String())
		}
	})
}
