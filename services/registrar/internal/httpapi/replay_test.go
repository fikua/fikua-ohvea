package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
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
	// The file ends it too, but later: the first end counts.
	online := library(t, newRegistrar(t, store)).Services[0].IntendedUses[0].RevokedAt
	later := strings.Replace(newcomer, `"intendedUseIdentifier":"library-card",`, `"intendedUseIdentifier":"library-card","revokedAt":"2031-01-01T00:00:00Z",`, 1)
	if use := library(t, withFile(t, store, with(later))).Services[0].IntendedUses[0]; online == nil || use.RevokedAt == nil || !use.RevokedAt.Equal(*online) {
		t.Errorf("the end is %v, and it was %v", use.RevokedAt, online)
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

// What an operator ended does not come back with a new application, when the
// register does not have it any more.
func TestWhatIsNotInTheRegisterHoldsTheEntity(t *testing.T) {
	again := strings.ReplaceAll(newcomer, "library-card", "another-card")
	held := func(t *testing.T, s registrar, id, body string) {
		t.Helper()
		if code, out := approve(t, s, id); code != http.StatusConflict {
			t.Errorf("an application of before is approved: %d %s", code, out)
		}
		if code, out := s.post(t, "", "/applications", body); code != http.StatusConflict {
			t.Errorf("a new application: %d %s", code, out)
		}
	}
	t.Run("the file takes the intended use of a revoked service", func(t *testing.T) {
		store := memory()
		s := newRegistrar(t, store)
		if code, _ := approve(t, s, apply(t, s, newcomer)); code != http.StatusNoContent {
			t.Fatal("not approved")
		}
		must(t, s, libraryStatus, `{"status":"revoked","reason":"r"}`)
		after := withFile(t, store, with(strings.ReplaceAll(newcomer, "NTRES-SANDBOXLIB", "NTRES-OTHERLIB")))
		if code, out := after.post(t, "", "/applications", again); code != http.StatusConflict {
			t.Errorf("a new application: %d %s", code, out)
		}
		// Without the conflict the entity is what it was: revoked.
		if got := library(t, newRegistrar(t, store)).Services[0].Status; got != model.StatusRevoked {
			t.Errorf("the service is %s", got)
		}
	})
	for status, code := range map[string]int{model.StatusRevoked: http.StatusConflict, model.StatusSuspended: http.StatusConflict, model.StatusActive: http.StatusAccepted} {
		t.Run("the file had the entity: "+status, func(t *testing.T) {
			store := memory()
			s := withFile(t, store, with(newcomer))
			must(t, s, libraryStatus, `{"status":"suspended","reason":"r"}`)
			if status != model.StatusSuspended {
				must(t, s, libraryStatus, `{"status":"`+status+`","reason":"r"}`)
			}
			if got, out := newRegistrar(t, store).post(t, "", "/applications", newcomer); got != code {
				t.Errorf("%d %s", got, out)
			}
		})
	}
	t.Run("with another identifier of the entity", func(t *testing.T) {
		store := memory()
		s := newRegistrar(t, store)
		const first, second = `{"identifier":"NTRES-SANDBOXLIB","type":"https://registrar.example/identifier-type/organization-identifier"}`, `{"identifier":"NTRES-SECOND","type":"https://registrar.example/identifier-type/organization-identifier"}`
		both := strings.Replace(newcomer, first, first+","+second, 1)
		if both == newcomer {
			t.Fatal("the application changed")
		}
		// A later version of the entity does not have the second identifier.
		for _, body := range []string{both, newcomer} {
			if code, out := approve(t, s, apply(t, s, body)); code != http.StatusNoContent {
				t.Fatalf("%d %s", code, out)
			}
		}
		must(t, s, libraryStatus, `{"status":"revoked","reason":"r"}`)
		after := withFile(t, store, with(strings.ReplaceAll(newcomer, "NTRES-SANDBOXLIB", "NTRES-OTHERLIB")))
		if code, out := after.post(t, "", "/applications", strings.Replace(again, first, second, 1)); code != http.StatusConflict {
			t.Errorf("%d %s", code, out)
		}
	})
	t.Run("with another identifier of an entity that was in the file", func(t *testing.T) {
		const first, second = `{"identifier":"NTRES-SANDBOXLIB","type":"https://registrar.example/identifier-type/organization-identifier"}`, `{"identifier":"NTRES-SECOND","type":"https://registrar.example/identifier-type/organization-identifier"}`
		store := memory()
		s := withFile(t, store, with(strings.Replace(newcomer, first, first+","+second, 1)))
		must(t, s, libraryStatus, `{"status":"revoked","reason":"r"}`)
		if code, out := newRegistrar(t, store).post(t, "", "/applications", strings.Replace(newcomer, first, second, 1)); code != http.StatusConflict {
			t.Errorf("%d %s", code, out)
		}
	})
	t.Run("one service ended and another one is active", func(t *testing.T) {
		from := strings.Index(newcomer, `{"serviceTradeName"`)
		films := strings.NewReplacer(`"serviceIdentifier":"library"`, `"serviceIdentifier":"films"`, "library-card", "film-card").Replace(strings.TrimSuffix(newcomer[from:], "]}"))
		two := strings.TrimSuffix(newcomer, "]}") + "," + films + "]}"
		filmsStatus := strings.Replace(libraryStatus, "/library/", "/films/", 1)
		store := memory()
		s := withFile(t, store, with(two))
		must(t, s, libraryStatus, `{"status":"revoked","reason":"r"}`)
		must(t, s, filmsStatus, `{"status":"suspended","reason":"r"}`)
		must(t, s, filmsStatus, `{"status":"active","reason":"r"}`)
		if code, out := newRegistrar(t, store).post(t, "", "/applications", newcomer); code != http.StatusConflict {
			t.Errorf("%d %s", code, out)
		}
	})
	t.Run("a version that is not used now", func(t *testing.T) {
		store := memory()
		s := newRegistrar(t, store)
		from := strings.Index(newcomer, `{"intendedUseIdentifier"`)
		films := strings.Replace(strings.TrimSuffix(newcomer[from:], "]}]}"), "library-card", "films", 1)
		for _, body := range []string{newcomer, strings.TrimSuffix(newcomer, "]}]}") + "," + films + "]}]}"} {
			if code, out := approve(t, s, apply(t, s, body)); code != http.StatusNoContent {
				t.Fatalf("%d %s", code, out)
			}
		}
		waiting := apply(t, s, strings.TrimSuffix(newcomer, "]}]}")+","+films+"]}]}")
		held(t, withFile(t, store, with(strings.NewReplacer("NTRES-SANDBOXLIB", "NTRES-OTHERLIB", "library-card", "films").Replace(newcomer))), waiting, newcomer)
	})
}

// recorded is a ledger that tells the certificates in force and the state of its context.
type recorded struct {
	regcert.Ledger
	last    []string
	stopped bool
}

func (r *recorded) Sync(ctx context.Context, ids []string) (map[string]int64, error) {
	r.last, r.stopped = ids, ctx.Err() != nil
	return r.Ledger.Sync(ctx, ids)
}

// The person who asks can go away when the change is kept.
type goneAfter struct {
	changes.Store
	cancel context.CancelFunc
}

func (g goneAfter) Append(ctx context.Context, e changes.Entry) (changes.Entry, error) {
	defer g.cancel()
	return g.Store.Append(ctx, e)
}

// lostAnswers is a log that does not answer some times. Each time it keeps the
// entry or not.
type lostAnswers struct {
	*changes.Memory
	times int
	keeps bool
	// refuses: it does not take an entry of before.
	refuses bool
}

func (l *lostAnswers) Append(ctx context.Context, e changes.Entry) (changes.Entry, error) {
	if l.times == 0 {
		if l.refuses && e.ID != 0 {
			return changes.Entry{}, changes.ErrStore
		}
		return l.Memory.Append(ctx, e)
	}
	l.times--
	if l.keeps {
		e, _ = l.Memory.Append(ctx, e)
	} else if e.ID == 0 {
		entries, _ := l.All(ctx)
		e.ID = int64(len(entries) + 1)
	}
	return e, errors.Join(changes.ErrStore, changes.ErrUnknown)
}

// A revocation whose answer is lost is in the register without a restart.
func TestAnUnsureChangeIsSolved(t *testing.T) {
	const entity, service = "NTRES-SANDBOXRP", "demo-portal"
	for name, keeps := range map[string]bool{"the log has it": true, "the log does not have it": false} {
		for _, asks := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				reg, err := register.Load(data.Register, base)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Test(t, func(t *testing.T) {
					live, store := register.NewLive(reg), &lostAnswers{Memory: &changes.Memory{}, times: 3, keeps: keeps}
					certified := 0
					desk, err := changes.Open(t.Context(), store, live, time.Now, func(context.Context) error { certified++; return nil })
					if err != nil {
						t.Fatal(err)
					}
					status := func() string {
						p, _ := live.Now().Service(entity, service)
						return p.Services[0].Status
					}
					set := func(to string) error { return desk.SetStatus(t.Context(), entity, service, to, "op", "r") }
					if err := set(model.StatusRevoked); !errors.Is(err, changes.ErrUnknown) || status() != model.StatusActive {
						t.Fatalf("%v, %s", err, status())
					}
					if err := set(model.StatusActive); !errors.Is(err, changes.ErrStore) || errors.Is(err, changes.ErrUnknown) {
						t.Errorf("a change over an unsure one: %v", err)
					}
					if asks {
						store.times = 0
						if err := set(model.StatusActive); err == nil {
							t.Error("the revoked service is active")
						}
					} else {
						time.Sleep(time.Minute)
						synctest.Wait()
					}
					entries, _ := store.All(t.Context())
					if status() != model.StatusRevoked || len(entries) != 1 || certified < 2 {
						t.Errorf("%s, %d entries, certified %d times", status(), len(entries), certified)
					}
					time.Sleep(time.Minute) // the attempts end
				})
			})
		}
	}
}

// unsureDesk is a desk that does not know whether the log has a revocation.
func unsureDesk(t *testing.T, store *lostAnswers) (*changes.Desk, func() string) {
	t.Helper()
	reg, err := register.Load(data.Register, base)
	if err != nil {
		t.Fatal(err)
	}
	live := register.NewLive(reg)
	desk, err := changes.Open(t.Context(), store, live, time.Now, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.SetStatus(t.Context(), "NTRES-SANDBOXRP", "demo-portal", model.StatusRevoked, "op", "r"); !errors.Is(err, changes.ErrUnknown) {
		t.Fatal(err)
	}
	return desk, func() string {
		p, _ := live.Now().Service("NTRES-SANDBOXRP", "demo-portal")
		return p.Services[0].Status
	}
}

func TestNoDecisionOverAnUnsureChange(t *testing.T) {
	var entity changes.Entity
	if err := json.Unmarshal([]byte(newcomer), &entity); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		store := &lostAnswers{Memory: &changes.Memory{}, times: 1}
		desk, status := unsureDesk(t, store)
		if err := desk.Apply(t.Context(), "a", entity); err != nil {
			t.Fatal(err)
		}
		store.times = 1
		if err := desk.Decide(t.Context(), "a", false, "op", "r"); !errors.Is(err, changes.ErrStore) {
			t.Errorf("a decision over an unsure change: %v", err)
		}
		if err := desk.Decide(t.Context(), "a", false, "op", "r"); err != nil || status() != model.StatusRevoked {
			t.Errorf("%v, %s", err, status())
		}
		time.Sleep(time.Minute)
	})
}

// A change that the log never takes does not stop the others.
func TestTheLogRefusesAnUnsureChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &lostAnswers{Memory: &changes.Memory{}, times: 1, refuses: true}
		desk, status := unsureDesk(t, store)
		time.Sleep(time.Minute)
		if status() != model.StatusActive {
			t.Errorf("it is %s, and the log does not say it", status())
		}
		// It is forgotten: it does not come back later, over another decision.
		store.refuses = false
		for _, to := range []string{model.StatusSuspended, model.StatusActive} {
			if err := desk.SetStatus(t.Context(), "NTRES-SANDBOXRP", "demo-portal", to, "op", "r"); err != nil || status() != to {
				t.Errorf("%v, %s", err, status())
			}
		}
		if err := desk.SetStatus(t.Context(), "NTRES-SANDBOXRP", "demo-portal", model.StatusRevoked, "op", "r"); err != nil || status() != model.StatusRevoked {
			t.Errorf("%v, %s", err, status())
		}
	})
}

func TestASuspensionRevokesAtOnce(t *testing.T) {
	reg, err := register.Load(data.Register, base)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := sign.NewDev(reg.CertificateProvider.Name, reg.CertificateProvider.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	live, ledger := register.NewLive(reg), &recorded{Ledger: &regcert.Memory{}}
	api := httpapi.New(live, provider, nil, base, "https://explorer.example/", clock).WithCertificates(provider, ledger)
	ctx, cancel := context.WithCancel(t.Context())
	desk, err := changes.Open(ctx, goneAfter{&changes.Memory{}, cancel}, live, clock, api.Certify)
	if err != nil {
		t.Fatal(err)
	}
	before := len(ledger.last)
	if before == 0 {
		t.Fatal("the start gives no indexes")
	}
	if err := desk.SetStatus(ctx, "NTRES-SANDBOXRP", "demo-portal", model.StatusSuspended, "op", "r"); err != nil {
		t.Fatal(err)
	}
	if len(ledger.last) >= before || ledger.stopped {
		t.Errorf("%d certificates in force, %d before; stopped: %v", len(ledger.last), before, ledger.stopped)
	}
}
