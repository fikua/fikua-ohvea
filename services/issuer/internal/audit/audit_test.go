package audit

import (
	"context"
	"sync"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// withMetrics installs an in-memory meter provider and returns a function
// that reads the counter's data points. The counter is created once per
// process, so it is built against this provider by resetting the once.
func withMetrics(t *testing.T) func() []metricdata.DataPoint[int64] {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	counterOnce, counter = onceReset()
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		counterOnce, counter = onceReset()
	})
	return func() []metricdata.DataPoint[int64] {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatal(err)
		}
		var points []metricdata.DataPoint[int64]
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == counterName {
					points = append(points, m.Data.(metricdata.Sum[int64]).DataPoints...)
				}
			}
		}
		return points
	}
}

func hasPoint(points []metricdata.DataPoint[int64], operation, outcome, errorType string) bool {
	for _, p := range points {
		op, _ := p.Attributes.Value(attribute.Key("operation"))
		out, _ := p.Attributes.Value(attribute.Key("outcome"))
		et, hasET := p.Attributes.Value(attribute.Key("error.type"))
		if op.AsString() == operation && out.AsString() == outcome && ((errorType == "" && !hasET) || et.AsString() == errorType) {
			return true
		}
	}
	return false
}

func TestEventsCountBusinessOperations(t *testing.T) {
	read := withMetrics(t)
	ctx := context.Background()

	IssuanceCreated(ctx, "iss-1", "urn:eudi:pid:1", "op-1")
	CredentialIssued(ctx, "iss-1", "urn:eudi:pid:1", "dc+sd-jwt")
	CredentialRevoked(ctx, "iss-1", "op-1")
	CredentialRejected(ctx, "invalid_token")
	TokenIssued(ctx, "wallet-1")
	TokenRejected(ctx, "invalid_grant")
	IdentityVerified(ctx)
	IdentityRejected(ctx)

	points := read()
	for _, want := range []struct{ operation, outcome, errorType string }{
		{"issuance.create", "success", ""},
		{"credential.issue", "success", ""},
		{"credential.revoke", "success", ""},
		{"credential.issue", "rejected", "invalid_token"},
		{"token.issue", "success", ""},
		{"token.issue", "rejected", "invalid_grant"},
		{"identity.verify", "verified", ""},
		{"identity.verify", "rejected", ""},
	} {
		if !hasPoint(points, want.operation, want.outcome, want.errorType) {
			t.Errorf("no count for %+v", want)
		}
	}
}

func TestEmitNeverFailsTheCaller(t *testing.T) {
	// With the default no-op logger provider this must simply return.
	Emit(context.Background(), "test.event", attribute.String("k", "v"))
}

func onceReset() (sync.Once, metric.Int64Counter) { return sync.Once{}, nil }
