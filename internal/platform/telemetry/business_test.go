package telemetry_test

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// Operations created before the meter provider is set still report to it:
// services create theirs at package init, before telemetry.Setup.
func TestOperationsCountWithClosedLabels(t *testing.T) {
	ops := telemetry.NewOperations()
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))

	ctx := context.Background()
	ops.Count(ctx, "credential.issue", telemetry.OutcomeSuccess, "")
	ops.Count(ctx, "credential.issue", telemetry.OutcomeRejected, "invalid_proof")
	ops.Time(ctx, "list.issue", telemetry.OutcomeSuccess, "", 2*time.Second)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	var histograms int
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				if m.Name != "ohvea.business.operations" {
					t.Errorf("counter name %q", m.Name)
				}
				for _, dp := range data.DataPoints {
					op, _ := dp.Attributes.Value(attribute.Key("operation"))
					outcome, _ := dp.Attributes.Value(attribute.Key("outcome"))
					et, _ := dp.Attributes.Value(attribute.Key("error.type"))
					counts[op.AsString()+"/"+outcome.AsString()+"/"+et.AsString()] = dp.Value
				}
			case metricdata.Histogram[float64]:
				if m.Name == "ohvea.business.duration" {
					histograms += len(data.DataPoints)
				}
			}
		}
	}
	if counts["credential.issue/success/"] != 1 || counts["credential.issue/rejected/invalid_proof"] != 1 || counts["list.issue/success/"] != 1 || histograms != 1 {
		t.Errorf("counts = %v, histograms = %d", counts, histograms)
	}
}

func TestCutAndErrorAttrs(t *testing.T) {
	long := make([]rune, 300)
	for i := range long {
		long[i] = 'é'
	}
	if got := telemetry.Cut(string(long)); len([]rune(got)) != 280 {
		t.Errorf("cut to %d runes", len([]rune(got)))
	}
	if attrs := telemetry.ErrorAttrs("x.failed", nil); len(attrs) != 1 {
		t.Errorf("attrs = %v", attrs)
	}
}
