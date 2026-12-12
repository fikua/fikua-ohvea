package telemetry

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Domain is the business domain of every Ohvea service: its counter is
// ohvea.business.operations (OBS-09). service.name tells the services apart.
const Domain = "ohvea"

// Outcomes of a business operation (OBS-09): a closed list.
const (
	OutcomeSuccess  = "success"
	OutcomeRejected = "rejected" // the client's request was refused (a 4xx)
	OutcomeError    = "error"    // the service failed
)

// Operations counts the business operations of one service in
// <domain>.business.operations, and times the scheduled ones in
// <domain>.business.duration, with the labels operation, outcome and, when
// the operation failed, error.type. The values come from closed lists: no
// identifier is ever a label (OBS-05).
type Operations struct {
	count    metric.Int64Counter
	duration metric.Float64Histogram
}

// NewOperations creates the instruments on the global meter provider, so
// call it after Setup.
func NewOperations() *Operations {
	meter := otel.Meter("github.com/fikua/fikua-ohvea")
	count, err := meter.Int64Counter(Domain+".business.operations",
		metric.WithDescription("Business operations, by operation and outcome"))
	if err != nil {
		slog.Error("business counter", "error.type", "telemetry.instrument", "error.message", Cut(err.Error()))
	}
	duration, err := meter.Float64Histogram(Domain+".business.duration", metric.WithUnit("s"),
		metric.WithDescription("Duration of scheduled business operations"))
	if err != nil {
		slog.Error("business timer", "error.type", "telemetry.instrument", "error.message", Cut(err.Error()))
	}
	return &Operations{count: count, duration: duration}
}

func labels(operation, outcome, errorType string) metric.MeasurementOption {
	attrs := []attribute.KeyValue{attribute.String("operation", operation), attribute.String("outcome", outcome)}
	if errorType != "" {
		attrs = append(attrs, attribute.String("error.type", errorType))
	}
	return metric.WithAttributes(attrs...)
}

// Count records one operation. errorType is empty on success.
func (o *Operations) Count(ctx context.Context, operation, outcome, errorType string) {
	if o == nil || o.count == nil {
		return
	}
	o.count.Add(ctx, 1, labels(operation, outcome, errorType))
}

// Classify tells a refused request from a failure of the service: code is
// the stable error.type, client is true for a refusal (a 4xx).
type Classify func(err error) (code string, client bool)

// Record counts one operation from its error: success when err is nil;
// rejected when classify says the client's request was refused, logged as
// INFO without the message, which can echo the request (OBS-05, OBS-08);
// error otherwise, logged as ERROR with the trace and the message.
func (o *Operations) Record(ctx context.Context, operation string, err error, classify Classify) {
	if err == nil {
		o.Count(ctx, operation, OutcomeSuccess, "")
		return
	}
	code, client := classify(err)
	if client {
		o.Count(ctx, operation, OutcomeRejected, code)
		slog.InfoContext(ctx, operation+" rejected", "error.type", code)
		return
	}
	o.Count(ctx, operation, OutcomeError, code)
	slog.ErrorContext(ctx, operation+" failed", ErrorAttrs(code, err)...)
}

// Time records one scheduled operation and how long it took.
func (o *Operations) Time(ctx context.Context, operation, outcome, errorType string, d time.Duration) {
	o.Count(ctx, operation, outcome, errorType)
	if o == nil || o.duration == nil {
		return
	}
	o.duration.Record(ctx, d.Seconds(), labels(operation, outcome, errorType))
}
