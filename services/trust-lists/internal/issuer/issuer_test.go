package issuer_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/issuer"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/schema"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/sign"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

var t0 = time.Date(2026, 12, 11, 10, 0, 0, 123, time.UTC)

type fixture struct {
	iss   *issuer.Issuer
	store *store.Memory
	cat   build.Catalog
	dev   *sign.Dev
	now   time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	cat, err := build.LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := sign.NewDev(cat.Operator.Territory, cat.Operator.Name)
	if err != nil {
		t.Fatal(err)
	}
	cat.Operator.Signer = dev.Certificate
	f := &fixture{store: store.NewMemory(), cat: cat, dev: dev, now: t0}
	f.rebuild(t)
	return f
}

func (f *fixture) rebuild(t *testing.T) {
	t.Helper()
	b, err := build.New("https://ohvea-trust.example", f.cat.Operator, f.cat.Lists)
	if err != nil {
		t.Fatal(err)
	}
	f.iss = &issuer.Issuer{Builder: b, Store: f.store, Signer: f.dev, Now: func() time.Time { return f.now }}
}

func TestFirstPassIssuesEveryListAsSequenceOneValidAgainstTheSchema(t *testing.T) {
	f := newFixture(t)
	results, err := f.iss.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 6 {
		t.Fatalf("%d results", len(results))
	}
	for _, r := range results {
		if !r.Issued || r.Sequence != 1 {
			t.Errorf("%+v", r)
		}
		v, err := f.store.Latest(context.Background(), r.List)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(v.JSON); err != nil {
			t.Errorf("%s: %v", r.List, err)
		}
		if _, err := sign.Verify(v.JWS, f.dev.Certificate); err != nil {
			t.Errorf("%s: %v", r.List, err)
		}
		var doc model.Document
		if err := json.Unmarshal(v.JSON, &doc); err != nil {
			t.Fatal(err)
		}
		info := doc.LoTE.ListAndSchemeInformation
		if info.LoTESequenceNumber != 1 || !info.ListIssueDateTime.Equal(t0.Truncate(time.Second)) {
			t.Errorf("%s: %+v", r.List, info)
		}
		// Every profile allows at most six months.
		if !info.NextUpdate.Equal(info.ListIssueDateTime.AddDate(0, 6, 0)) {
			t.Errorf("%s: next update %v", r.List, info.NextUpdate)
		}
	}
}

func TestSameContentIssuesNothing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.iss.Once(ctx); err != nil {
		t.Fatal(err)
	}
	f.now = t0.AddDate(0, 0, 60)
	results, err := f.iss.Once(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Issued || r.Sequence != 1 {
			t.Errorf("%+v", r)
		}
	}
}

func TestChangedEntityIssuesTheNextSequence(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.iss.Once(ctx); err != nil {
		t.Fatal(err)
	}
	f.cat.Lists[0].Entities[0].Services[0].Name = "Renamed service"
	f.rebuild(t)
	f.now = t0.Add(time.Hour)
	results, err := f.iss.Once(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		changed := r.List == f.cat.Lists[0].Name
		if r.Issued != changed {
			t.Errorf("%+v", r)
		}
		if changed && (r.Sequence != 2 || r.Reason != "content changed") {
			t.Errorf("%+v", r)
		}
	}
	v, _ := f.store.Latest(ctx, f.cat.Lists[0].Name)
	if v.Sequence != 2 || !v.IssuedAt.Equal(f.now.Truncate(time.Second)) {
		t.Errorf("%+v", v)
	}
	if h, _ := f.store.History(ctx, f.cat.Lists[0].Name); len(h) != 2 {
		t.Errorf("history = %d", len(h))
	}
}

func TestNextUpdateWithin30DaysIssuesANewVersion(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.iss.Once(ctx); err != nil {
		t.Fatal(err)
	}
	// 29 days before the next update (six months after t0).
	f.now = t0.AddDate(0, 6, -29)
	results, err := f.iss.Once(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.Issued || r.Sequence != 2 || r.Reason != "next update is near" {
			t.Errorf("%+v", r)
		}
	}
	// 31 days before: not yet.
	f2 := newFixture(t)
	if _, err := f2.iss.Once(ctx); err != nil {
		t.Fatal(err)
	}
	f2.now = t0.AddDate(0, 6, -31)
	results, _ = f2.iss.Once(ctx)
	for _, r := range results {
		if r.Issued {
			t.Errorf("%+v", r)
		}
	}
}

type failingSigner struct{ jws []byte }

func (f failingSigner) SignJAdES(context.Context, []byte) ([]byte, error) {
	if f.jws == nil {
		return nil, errors.New("boom")
	}
	return f.jws, nil
}

func TestSigningFailuresIssueNothing(t *testing.T) {
	f := newFixture(t)
	other, _ := sign.NewDev("EU", "Sandbox EU Scheme Operator (TEST)")
	forged, _ := other.SignJAdES(context.Background(), []byte("{}"))
	good, _ := f.dev.SignJAdES(context.Background(), []byte(`{"not":"the lote"}`))
	for name, s := range map[string]sign.Signer{
		"error":         failingSigner{},
		"other key":     failingSigner{jws: forged},
		"other payload": failingSigner{jws: good},
	} {
		t.Run(name, func(t *testing.T) {
			f.iss.Signer = s
			if _, err := f.iss.Once(context.Background()); err == nil {
				t.Fatal("no error")
			}
			if _, err := f.store.Latest(context.Background(), "pid-providers"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("a version was stored: %v", err)
			}
		})
	}
}

func TestCheckUnknownListAndRunStops(t *testing.T) {
	f := newFixture(t)
	if _, err := f.iss.Check(context.Background(), "nope"); err == nil {
		t.Error("unknown list")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.iss.Run(ctx, time.Hour) // returns at once
	if err := f.iss.LogOnce(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestRunPassesAgainAfterTheInterval(t *testing.T) {
	f := newFixture(t)
	f.iss.Signer = failingSigner{}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.iss.Run(ctx, 20*time.Millisecond)
}

func TestRealClockIsUsedByDefault(t *testing.T) {
	f := newFixture(t)
	f.iss.Now = nil
	if _, err := f.iss.Check(context.Background(), "pid-providers"); err != nil {
		t.Fatal(err)
	}
}

// TS 119 602, table H.3: a status does not start before the list that says it.
func TestAStatusStartsWithItsVersion(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const name = "pub-eaa-providers"
	pass := func() (int, time.Time) {
		t.Helper()
		f.rebuild(t)
		if _, err := f.iss.Once(ctx); err != nil {
			t.Fatal(err)
		}
		v, err := f.store.Latest(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		var doc model.Document
		if err := json.Unmarshal(v.JSON, &doc); err != nil {
			t.Fatal(err)
		}
		return v.Sequence, doc.LoTE.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation.StatusStartingTime.Time
	}
	pass()
	f.now = t0.AddDate(0, 0, 5)
	issued := f.now.Truncate(time.Second)
	for i, l := range f.cat.Lists {
		if l.Name == name {
			f.cat.Lists[i].Entities[0].StatusChanges = []model.StatusChange{{Status: model.StatusSuspended, Since: t0.AddDate(0, 0, 3), Reason: "breach"}}
		}
	}
	if seq, since := pass(); seq != 2 || !since.Equal(issued) {
		t.Errorf("version %d, since %v, issued %v", seq, since, issued)
	}
	if seq, _ := pass(); seq != 2 {
		t.Errorf("nothing changed, and the version is %d", seq)
	}
	f.now = f.now.AddDate(0, 5, 10)
	if seq, since := pass(); seq != 3 || !since.Equal(issued) {
		t.Errorf("a renewal: version %d, since %v", seq, since)
	}

	// A program that did not keep the dates wrote a version (a rollback).
	v, err := f.store.Latest(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	v.Sequence, v.StatusDates = v.Sequence+1, nil
	if err := f.store.Add(ctx, v); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.AddDate(0, 5, 10)
	if seq, since := pass(); seq != 5 || !since.Equal(issued) {
		t.Errorf("after a rollback: version %d, since %v", seq, since)
	}

	// Somebody deletes the line: that list waits, and the others go on.
	for i, l := range f.cat.Lists {
		if l.Name == name {
			f.cat.Lists[i].Entities[0].StatusChanges = nil
		}
	}
	f.now = f.now.AddDate(0, 5, 10)
	f.rebuild(t)
	if _, err := f.iss.Once(ctx); err == nil || !strings.Contains(err.Error(), "put its line back") {
		t.Errorf("a deleted change: %v", err)
	}
	if v, err := f.store.Latest(ctx, name); err != nil || v.Sequence != 5 {
		t.Errorf("version %d without the change, %v", v.Sequence, err)
	}
	if v, err := f.store.Latest(ctx, "pid-providers"); err != nil || !v.IssuedAt.Equal(f.now.Truncate(time.Second)) {
		t.Errorf("the other lists wait too: %v, %v", v.IssuedAt, err)
	}
}
