package telemetry_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// collect reads the counter's points as "operation/outcome/error.type" ->
// value, and the number of timer points.
func collect(t *testing.T, reader *sdkmetric.ManualReader) (map[string]int64, int) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	timers := 0
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			addCounts(counts, m)
			timers += timerPoints(m)
		}
	}
	return counts, timers
}

func addCounts(counts map[string]int64, m metricdata.Metrics) {
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok || m.Name != "ohvea.business.operations" {
		return
	}
	for _, dp := range sum.DataPoints {
		counts[label(dp.Attributes, "operation")+"/"+label(dp.Attributes, "outcome")+"/"+label(dp.Attributes, "error.type")] = dp.Value
	}
}

func timerPoints(m metricdata.Metrics) int {
	if h, ok := m.Data.(metricdata.Histogram[float64]); ok && m.Name == "ohvea.business.duration" {
		return len(h.DataPoints)
	}
	return 0
}

func label(set attribute.Set, key string) string {
	v, _ := set.Value(attribute.Key(key))
	return v.AsString()
}

// Operations created before the meter provider is set still report to it:
// services create theirs at package init, before telemetry.Setup.
func TestOperationsCountWithClosedLabels(t *testing.T) {
	ops := telemetry.NewOperations()
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	ctx := context.Background()
	classify := func(err error) (string, bool) { return err.Error(), err.Error() == "invalid_proof" }
	ops.Record(ctx, "credential.issue", nil, classify)
	ops.Record(ctx, "credential.issue", errors.New("invalid_proof"), classify)
	ops.Record(ctx, "credential.issue", errors.New("server_error"), classify)
	ops.Time(ctx, "list.check", telemetry.OutcomeSuccess, "", 2*time.Second)

	counts, timers := collect(t, reader)
	want := map[string]int64{"credential.issue/success/": 1, "credential.issue/rejected/invalid_proof": 1,
		"credential.issue/error/server_error": 1, "list.check/success/": 1}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("%s = %d, want %d (all: %v)", k, counts[k], v, counts)
		}
	}
	if timers != 1 {
		t.Errorf("timer points = %d", timers)
	}
}

func TestNilOperationsDoNothing(t *testing.T) {
	var ops *telemetry.Operations
	ops.Count(context.Background(), "x", telemetry.OutcomeSuccess, "")
	ops.Time(context.Background(), "x", telemetry.OutcomeSuccess, "", time.Second)
}

func TestCutAndErrorAttrs(t *testing.T) {
	long := make([]rune, 300)
	for i := range long {
		long[i] = 'é'
	}
	if got := telemetry.Cut(string(long)); len([]rune(got)) != 280 {
		t.Errorf("cut to %d runes", len([]rune(got)))
	}
	if got := telemetry.Cut("short"); got != "short" {
		t.Errorf("cut = %q", got)
	}
	if attrs := telemetry.ErrorAttrs("x.failed", nil); len(attrs) != 1 {
		t.Errorf("attrs = %v", attrs)
	}
	if attrs := telemetry.ErrorAttrs("x.failed", errors.New("boom")); len(attrs) != 2 {
		t.Errorf("attrs = %v", attrs)
	}
}

// An outgoing call inside a span carries its traceparent.
func TestHTTPClientPropagatesTheTrace(t *testing.T) {
	otel.SetTracerProvider(sdktrace.NewTracerProvider())
	otel.SetTextMapPropagator(propagation.TraceContext{})
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("traceparent")
	}))
	defer srv.Close()

	ctx, span := otel.Tracer("test").Start(context.Background(), "request")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := telemetry.HTTPClient(5 * time.Second).Do(req)
	span.End()
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if tp := <-got; tp == "" || tp[3:35] != span.SpanContext().TraceID().String() {
		t.Errorf("traceparent = %q, want trace %s", tp, span.SpanContext().TraceID())
	}
}
