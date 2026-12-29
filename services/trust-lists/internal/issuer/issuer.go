// Package issuer decides when a list gets a new version, and issues it: it
// builds the list, stamps it, validates it against the ETSI schema, signs it,
// checks the signature and stores it.
package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/schema"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/sign"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

// RenewBefore: a list is issued again when its NextUpdate is closer than this.
const RenewBefore = 30 * 24 * time.Hour

// DefaultInterval is how often Run checks the lists.
const DefaultInterval = 24 * time.Hour

// Issuer issues the versions of the lists of one builder.
type Issuer struct {
	Builder *build.Builder
	Store   store.Store
	Signer  sign.Signer
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (i *Issuer) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

// Result of looking at one list.
type Result struct {
	List     string
	Issued   bool
	Sequence int
	Reason   string
}

// Once looks at every list, in order, and issues those that need it. It goes
// on after a failure and returns all the failures together.
func (i *Issuer) Once(ctx context.Context) ([]Result, error) {
	var results []Result
	var errs []error
	for _, def := range i.Builder.Lists() {
		start := time.Now()
		r, err := i.Check(ctx, def.Name)
		if err != nil {
			operations.Time(ctx, opListCheck, telemetry.OutcomeError, "list_not_issued", time.Since(start))
			errs = append(errs, fmt.Errorf("list %q: %w", def.Name, err))
			continue
		}
		operations.Time(ctx, opListCheck, telemetry.OutcomeSuccess, "", time.Since(start))
		results = append(results, r)
	}
	return results, errors.Join(errs...)
}

// opListCheck is the business operation of the trust-lists service
// (OBS-09): check one list and issue a new version when it needs one.
const opListCheck = "list.check"

// operations is ohvea.business.operations for the trust-lists service.
var operations = telemetry.NewOperations()

// RetryAfterFailure is how long Run waits after a failed pass.
const RetryAfterFailure = 5 * time.Minute

// Run waits and calls Once, again and again, until ctx ends: interval after a
// pass that worked, RetryAfterFailure (or interval, if shorter) after one that
// failed. The caller does the first pass.
func (i *Issuer) Run(ctx context.Context, interval time.Duration) {
	wait := interval
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = interval
		if err := i.LogOnce(ctx); err != nil {
			wait = min(interval, RetryAfterFailure)
		}
	}
}

// LogOnce is Once as one trace (a scheduled job, OBS-11), logging what it
// did.
func (i *Issuer) LogOnce(ctx context.Context) error {
	ctx, span := otel.Tracer("github.com/fikua/fikua-ohvea/services/trust-lists").Start(ctx, "trust-lists pass")
	defer span.End()
	results, err := i.Once(ctx)
	for _, r := range results {
		if r.Issued {
			slog.InfoContext(ctx, "list issued", "list", r.List, "sequence", r.Sequence, "reason", r.Reason)
		}
	}
	if err != nil {
		span.SetStatus(codes.Error, "lists not issued")
		slog.ErrorContext(ctx, "lists not issued", telemetry.ErrorAttrs("list_not_issued", errors.New(oneLine(err)))...)
	}
	return err
}

// Check issues a new version of the list when its content changed or its
// NextUpdate is less than RenewBefore away; the first version has sequence 1.
func (i *Issuer) Check(ctx context.Context, name string) (Result, error) {
	def, err := i.definition(name)
	if err != nil {
		return Result{}, err
	}
	// The hash is of the definition: a renewal has the same one.
	content, err := i.Builder.Build(name, nil)
	if err != nil {
		return Result{}, err
	}
	hash, err := content.ContentHash()
	if err != nil {
		return Result{}, err
	}
	now := i.now().UTC().Truncate(time.Second)

	sequence, reason := 1, "first version"
	latest, err := i.Store.Latest(ctx, name)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return Result{}, err
	default:
		switch {
		case latest.ContentHash != hash:
			reason = "content changed"
		case latest.NextUpdate.Sub(now) < RenewBefore:
			reason = "next update is near"
		default:
			return Result{List: name, Sequence: latest.Sequence}, nil
		}
		sequence = latest.Sequence + 1
	}

	published, err := store.StatusDates(ctx, i.Store, name)
	if err != nil {
		return Result{}, err
	}
	dates, err := model.StatusDates(published).Next(def.Entities, now, sequence == 1)
	if err != nil {
		return Result{}, err
	}
	if content, err = i.Builder.Build(name, dates); err != nil {
		return Result{}, err
	}
	v, err := i.issue(ctx, def, content, hash, sequence, now, dates)
	if err != nil {
		return Result{}, err
	}
	return Result{List: name, Issued: true, Sequence: v.Sequence, Reason: reason}, nil
}

func (i *Issuer) issue(ctx context.Context, def model.ListDef, content model.LoTE, hash string, sequence int, now time.Time, dates model.StatusDates) (store.Version, error) {
	p, err := profile.Get(def.Profile)
	if err != nil {
		return store.Version{}, err
	}
	next := p.MaxNextUpdate(now)
	info := &content.ListAndSchemeInformation
	info.LoTESequenceNumber = sequence
	info.ListIssueDateTime = model.Time{Time: now}
	info.NextUpdate = model.Time{Time: next}

	payload, err := json.Marshal(model.Document{LoTE: content})
	if err != nil {
		return store.Version{}, err
	}
	if err := schema.Validate(payload); err != nil {
		return store.Version{}, err
	}
	op := i.Builder.Operator()
	jws, err := i.Signer.SignJAdES(ctx, payload)
	if err != nil {
		return store.Version{}, fmt.Errorf("signing: %w", err)
	}
	verified, err := sign.Verify(jws, op.Signer)
	if err != nil {
		return store.Version{}, fmt.Errorf("checking the signature: %w", err)
	}
	if !sameJSON(verified.Payload, payload) {
		return store.Version{}, errors.New("checking the signature: the signed payload is not the LoTE")
	}
	v := store.Version{List: def.Name, Sequence: sequence, IssuedAt: now, NextUpdate: next, ContentHash: hash, StatusDates: dates, JSON: payload, JWS: jws}
	if err := i.Store.Add(ctx, v); err != nil {
		return store.Version{}, err
	}
	return v, nil
}

func (i *Issuer) definition(name string) (model.ListDef, error) {
	for _, d := range i.Builder.Lists() {
		if d.Name == name {
			return d, nil
		}
	}
	return model.ListDef{}, fmt.Errorf("unknown list %q", name)
}

// sameJSON compares two JSON documents by value: the signing service may
// serialise the payload it signs in its own way.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// oneLine is err as a single line: the error can carry text from Fikua Sign's
// response, and a line break in a log value could forge another entry.
func oneLine(err error) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
}
