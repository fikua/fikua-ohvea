package model_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
)

func TestTimeIsUTCWholeSecondsWithZ(t *testing.T) {
	in := time.Date(2026, 12, 11, 12, 0, 0, 999, time.FixedZone("CET", 3600))
	b, err := json.Marshal(model.Time{Time: in})
	if err != nil || string(b) != `"2026-12-11T11:00:00Z"` {
		t.Fatalf("%s %v", b, err)
	}
	var out model.Time
	if err := json.Unmarshal([]byte(`"2026-12-11T12:00:00+01:00"`), &out); err != nil || !out.Equal(in.Truncate(time.Second)) {
		t.Fatalf("%v %v", out, err)
	}
	for _, bad := range []string{`"yesterday"`, `5`} {
		if err := json.Unmarshal([]byte(bad), &out); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
