package telemetry

import (
	"log/slog"
	"os"
	"unicode/utf8"
)

// maxErrorMessage is the length error.message is cut at (OBS-08).
const maxErrorMessage = 280

// Cut shortens an error message to 280 characters (OBS-08).
func Cut(msg string) string {
	if utf8.RuneCountInString(msg) <= maxErrorMessage {
		return msg
	}
	return string([]rune(msg)[:maxErrorMessage])
}

// ErrorAttrs are the attributes of an error log record (OBS-08): the stable
// code error.type and the message, cut. Pass them to slog.ErrorContext so
// the record also carries trace_id and span_id. The message must hold no
// personal data (OBS-05).
func ErrorAttrs(errorType string, err error) []any {
	attrs := []any{slog.String("error.type", errorType)}
	if err != nil {
		attrs = append(attrs, slog.String("error.message", Cut(err.Error())))
	}
	return attrs
}

// Fatal logs a start-up failure as ERROR with its code and stops the
// process. A service cannot run without what failed (configuration, keys,
// database), so it stops loudly instead of serving half-configured.
func Fatal(msg, errorType string, err error) {
	slog.Error(msg, ErrorAttrs(errorType, err)...)
	os.Exit(1)
}
