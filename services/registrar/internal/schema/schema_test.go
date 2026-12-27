package schema_test

import (
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/schema"
)

func TestValidate(t *testing.T) {
	service := func(member string, value any) map[string]any {
		return map[string]any{"services": []any{map[string]any{member: value}}}
	}
	if err := schema.Validate(service("status", "active")); err != nil {
		t.Error(err)
	}
	// The published schema lets these pass: see the package comment.
	for name, entity := range map[string]any{
		"/services/0/status":       service("status", "unknown"),
		"/services/0/createdAt":    service("createdAt", "2026-12-23"),
		"/services/0/intendedUses": service("intendedUses", []any{map[string]any{"purpose": []any{}}}),
		"/isPSB":                   map[string]any{"isPSB": "no"},
	} {
		if err := schema.Validate(entity); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := schema.Validate(func() {}); err == nil {
		t.Error("a value that is not JSON passes")
	}
}
