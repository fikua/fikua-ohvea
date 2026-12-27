package build

import (
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
)

// suspend builds the published list name after its first entity is suspended.
func suspend(t *testing.T, name string, s model.Suspension) (model.LoTE, error) {
	t.Helper()
	cat, err := LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range cat.Lists {
		if l.Name == name {
			cat.Lists[i].Entities[0].Suspension = s
		}
	}
	b, err := New("https://trust.example", cat.Operator, cat.Lists)
	if err != nil {
		return model.LoTE{}, err
	}
	return b.Build(name)
}

func TestASuspendedEntityIsNotTrusted(t *testing.T) {
	since := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
	for _, status := range []string{model.StatusSuspended, model.StatusWithdrawn} {
		s := model.Suspension{Status: status, Since: since, Reason: "breach"}
		lote, err := suspend(t, "pid-providers", s)
		if err != nil || len(lote.TrustedEntitiesList) != 0 {
			t.Errorf("%s PID provider: %d entities, %v", status, len(lote.TrustedEntitiesList), err)
		}
		lote, err = suspend(t, "pub-eaa-providers", s)
		if err != nil || len(lote.TrustedEntitiesList) != 1 {
			t.Fatalf("%s PuB-EAA provider: %v", status, err)
		}
		svc := lote.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation
		if svc.ServiceStatus != "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn" || !svc.StatusStartingTime.Equal(since) {
			t.Errorf("%s: status %q since %v", status, svc.ServiceStatus, svc.StatusStartingTime)
		}
	}
	for name, s := range map[string]model.Suspension{
		"unknown status": {Status: "gone", Since: since, Reason: "x"},
		"no date":        {Status: model.StatusSuspended, Reason: "x"},
		"no reason":      {Status: model.StatusSuspended, Since: since},
		"no status":      {Since: since},
	} {
		if _, err := suspend(t, "pid-providers", s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
