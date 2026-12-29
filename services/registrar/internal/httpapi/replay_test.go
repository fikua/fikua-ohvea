package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

const portalStatus = "/operator/wrp/NTRES-SANDBOXRP/services/demo-portal/status"

// must sends an operator's decision that has to work.
func must(t *testing.T, s registrar, path, body string) {
	t.Helper()
	if code, out := s.post(t, "op", path, body); code != http.StatusNoContent {
		t.Fatalf("%s: %d %s", body, code, out)
	}
}

// with is register.yaml with one more entity.
func with(entity string) string {
	return strings.TrimRight(string(data.Register), "\n") + "\n  - " + strings.ReplaceAll(entity, "\n", " ") + "\n"
}

// suspended is register.yaml with the demo portal suspended at that time.
func suspended(t *testing.T, at string) string {
	t.Helper()
	raw := string(data.Register)
	from := strings.Index(raw, "serviceIdentifier: demo-portal")
	if from < 0 {
		t.Fatal("register.yaml changed")
	}
	out := raw[:from] + strings.Replace(raw[from:], "status: active", `status: suspended
        suspendedAt: `+at, 1)
	if out == raw {
		t.Fatal("register.yaml changed")
	}
	return out
}

func portal(t *testing.T, s registrar) int {
	t.Helper()
	resp, _ := get(t, s.URL+certificatePath)
	return resp.StatusCode
}

// Nobody asks for the certificates between the two decisions.
func TestASuspensionRevokesWhenNobodyLooks(t *testing.T) {
	s := newRegistrar(t, memory())
	before := s.certificate(t)
	must(t, s, portalStatus, `{"status":"suspended","reason":"r"}`)
	must(t, s, portalStatus, `{"status":"active","reason":"r"}`)
	if s.status(t, before) != 1 {
		t.Error("the certificate of before the suspension is valid")
	}
	if s.status(t, s.certificate(t)) != 0 {
		t.Error("the new certificate is not valid")
	}
}

// The restart comes before anybody sees the suspension of the file.
func TestARestartRevokesWhenNobodyLooks(t *testing.T) {
	store := memory()
	before := newRegistrar(t, store).certificate(t)
	withFile(t, store, suspended(t, "2027-01-01T00:00:00Z"))
	if s := newRegistrar(t, store); s.status(t, before) != 1 {
		t.Error("the certificate of before the suspension is valid")
	}
}

// brokenLedger is a database that fails.
type brokenLedger struct{}

func (brokenLedger) Sync(context.Context, []string) (map[string]int64, error) {
	return nil, errors.New("no database")
}

func TestASuspensionDoesNotWaitForTheCertificates(t *testing.T) {
	store := memory()
	store.ledger = brokenLedger{}
	s := newRegistrar(t, store)
	must(t, s, portalStatus, `{"status":"suspended","reason":"r"}`)
	if code, _ := s.post(t, "op", portalStatus, `{"status":"active","reason":"r"}`); code != http.StatusServiceUnavailable {
		t.Errorf("activated while the old certificate can still be valid: %d", code)
	}
	if code, _ := approve(t, s, apply(t, s, newcomer)); code != http.StatusServiceUnavailable {
		t.Errorf("approved while an old certificate can still be valid: %d", code)
	}
}

// The file takes an entity with dates that are later than what the log says.
func TestTheFileIsLaterThanAStatus(t *testing.T) {
	for _, status := range []string{model.StatusSuspended, model.StatusRevoked} {
		t.Run(status, func(t *testing.T) {
			store := memory()
			s := newRegistrar(t, store)
			if code, _ := approve(t, s, apply(t, s, newcomer)); code != http.StatusNoContent {
				t.Fatal("not approved")
			}
			must(t, s, libraryStatus, `{"status":"`+status+`","reason":"r"}`)
			after := withFile(t, store, with(strings.ReplaceAll(newcomer, "2027-01-01", "2030-01-01")))
			if got := library(t, after).Services[0].Status; got != status {
				t.Errorf("the service is %s", got)
			}
		})
	}
}

// A pull request uses the intendedUseIdentifier of an online entity: the file
// wins and the registrar starts.
func TestTheFileTakesAnIdentifier(t *testing.T) {
	store := memory()
	s := newRegistrar(t, store)
	if code, _ := approve(t, s, apply(t, s, newcomer)); code != http.StatusNoContent {
		t.Fatal("not approved")
	}
	must(t, s, libraryStatus, `{"status":"suspended","reason":"r"}`)
	after := withFile(t, store, with(strings.ReplaceAll(newcomer, "NTRES-SANDBOXLIB", "NTRES-OTHERLIB")))
	if resp, _ := get(t, after.URL+"/wrp/NTRES-SANDBOXLIB"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("two entities have the same intended use: %d", resp.StatusCode)
	}
	if resp, _ := get(t, after.URL+"/wrp/NTRES-OTHERLIB"); resp.StatusCode != http.StatusOK {
		t.Errorf("the entity of the file: %d", resp.StatusCode)
	}
	after.status(t, after.certificate(t))
}

var ended = strings.Replace(newcomer, `"intendedUseIdentifier":"library-card",`, `"intendedUseIdentifier":"library-card","revokedAt":"2020-01-01T00:00:00Z",`, 1)

// An intended use that ended online is still ended in the file.
func TestTheFileDoesNotBringBackAnIntendedUse(t *testing.T) {
	store := memory()
	s := newRegistrar(t, store)
	for _, body := range []string{newcomer, ended} {
		if code, out := approve(t, s, apply(t, s, body)); code != http.StatusNoContent {
			t.Fatalf("%d %s", code, out)
		}
	}
	for name, createdAt := range map[string]string{"earlier": "2020-01-01", "later": "2030-01-01"} {
		after := withFile(t, store, with(strings.ReplaceAll(newcomer, "2027-01-01", createdAt)))
		if use := library(t, after).Services[0].IntendedUses[0]; use.RevokedAt == nil {
			t.Errorf("%s: the intended use came back", name)
		}
	}
}

// The entry ends a use and adds one whose identifier the file takes later: it is
// not used, and what it ended is still ended.
func TestAnEntryThatIsNotUsedStillEnds(t *testing.T) {
	store := memory()
	s := newRegistrar(t, store)
	from := strings.Index(newcomer, `{"intendedUseIdentifier"`)
	films := strings.Replace(strings.TrimSuffix(newcomer[from:], "]}]}"), "library-card", "films", 1)
	for _, body := range []string{newcomer, strings.TrimSuffix(ended, "]}]}") + "," + films + "]}]}"} {
		if code, out := approve(t, s, apply(t, s, body)); code != http.StatusNoContent {
			t.Fatalf("%d %s", code, out)
		}
	}
	other := strings.NewReplacer("NTRES-SANDBOXLIB", "NTRES-OTHERLIB", "library-card", "films").Replace(newcomer)
	uses := library(t, withFile(t, store, with(other))).Services[0].IntendedUses
	if len(uses) != 1 || uses[0].RevokedAt == nil {
		t.Errorf("%+v", uses)
	}
}

func TestThePullRequestSuspendsAgain(t *testing.T) {
	store := memory()
	const first, second = "2027-01-01T00:00:00Z", "2027-01-02T00:00:00Z"
	s := withFile(t, store, suspended(t, first))
	if portal(t, s) != http.StatusNotFound {
		t.Fatal("the file does not suspend")
	}
	must(t, s, portalStatus, `{"status":"active","reason":"r"}`)
	if portal(t, s) != http.StatusOK {
		t.Fatal("not active")
	}
	if got := portal(t, withFile(t, store, suspended(t, first))); got != http.StatusOK {
		t.Errorf("the restart lost the activation: %d", got)
	}
	again := withFile(t, store, suspended(t, second))
	if got := portal(t, again); got != http.StatusNotFound {
		t.Errorf("the second suspension of the file is ignored: %d", got)
	}
	must(t, again, portalStatus, `{"status":"active","reason":"r"}`)
	if got := portal(t, withFile(t, store, suspended(t, second))); got != http.StatusOK {
		t.Errorf("the second activation is lost: %d", got)
	}
}

// The activation of an operator's suspension is not that of the file's.
func TestThePullRequestSuspendsAfterAnActivation(t *testing.T) {
	store := memory()
	s := newRegistrar(t, store)
	must(t, s, portalStatus, `{"status":"suspended","reason":"r"}`)
	must(t, s, portalStatus, `{"status":"active","reason":"r"}`)
	if got := portal(t, withFile(t, store, suspended(t, "2027-01-01T00:00:00Z"))); got != http.StatusNotFound {
		t.Errorf("the suspension of the file is ignored: %d", got)
	}
}

func TestAnActivationEndsAFutureSuspension(t *testing.T) {
	s := withFile(t, memory(), suspended(t, "2099-01-01T00:00:00Z"))
	must(t, s, portalStatus, `{"status":"active","reason":"r"}`)
	if got := portal(t, s); got != http.StatusOK {
		t.Errorf("it said yes and changed nothing: %d", got)
	}
}

func TestAnApplicationBeforeAnotherIsOld(t *testing.T) {
	s := newRegistrar(t, memory())
	first, second := apply(t, s, newcomer), apply(t, s, strings.Replace(newcomer, "Lends books.", "Lends films.", 1))
	if code, _ := approve(t, s, second); code != http.StatusNoContent {
		t.Fatal("not approved")
	}
	if code, _ := approve(t, s, first); code != http.StatusConflict {
		t.Errorf("the older application goes over the newer one: %d", code)
	}
}

func TestAnApplicationCannotDeleteOrEnd(t *testing.T) {
	s := newRegistrar(t, memory())
	if code, _ := approve(t, s, apply(t, s, newcomer)); code != http.StatusNoContent {
		t.Fatal("not approved")
	}
	if code, _ := s.post(t, "", "/applications", strings.Replace(newcomer, `"library-card"`, `"another-use"`, 1)); code != http.StatusBadRequest {
		t.Errorf("an intended use is deleted: %d", code)
	}
	revoked := strings.Replace(newcomer, `"country":"ES",`, `"country":"ES","revokedAt":"2027-02-01T00:00:00Z",`, 1)
	if code, out := approve(t, s, apply(t, s, revoked)); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, out)
	}
	if library(t, s).RevokedAt != nil {
		t.Error("the applicant sets the end of the entity")
	}
}

func TestOneDecisionForEachApplication(t *testing.T) {
	s := newRegistrar(t, memory())
	id := apply(t, s, newcomer)
	var wg sync.WaitGroup
	codes := make([]int, 20)
	for i := range codes {
		wg.Go(func() { codes[i], _ = approve(t, s, id) })
	}
	wg.Wait()
	done := 0
	for _, code := range codes {
		if code == http.StatusNoContent {
			done++
		}
	}
	if done != 1 {
		t.Errorf("%d decisions", done)
	}
}
