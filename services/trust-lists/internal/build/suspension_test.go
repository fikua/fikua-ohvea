package build

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/schema"
)

func day(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }

// change builds the published list name after the changes of its first entity.
func change(t *testing.T, name string, changes ...model.StatusChange) (model.LoTE, error) {
	t.Helper()
	cat, err := LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range cat.Lists {
		if l.Name == name {
			cat.Lists[i].Entities[0].StatusChanges = changes
		}
	}
	b, err := New("https://trust.example", cat.Operator, cat.Lists)
	if err != nil {
		return model.LoTE{}, err
	}
	return b.Build(name, nil)
}

const (
	notified  = "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified"
	withdrawn = "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn"
)

func TestTheStatusOfAnEntity(t *testing.T) {
	suspended := model.StatusChange{Status: model.StatusSuspended, Since: day(12), Reason: "breach"}
	reinstated := model.StatusChange{Status: model.StatusReinstated, Since: day(14), Reason: "repaired"}
	ended := model.StatusChange{Status: model.StatusWithdrawn, Since: day(16), Reason: "asked for it"}
	type period struct {
		status string
		since  time.Time
	}
	start := period{notified, day(11)}
	for name, c := range map[string]struct {
		changes []model.StatusChange
		listed  bool     // in a list without service status
		want    []period // in a list with it: the current one and the history
	}{
		"in good standing":   {nil, true, []period{start}},
		"suspended":          {[]model.StatusChange{suspended}, false, []period{{withdrawn, day(12)}, start}},
		"reinstated":         {[]model.StatusChange{suspended, reinstated}, true, []period{{notified, day(14)}, {withdrawn, day(12)}, start}},
		"withdrawn":          {[]model.StatusChange{suspended, reinstated, ended}, false, []period{{withdrawn, day(16)}, {notified, day(14)}, {withdrawn, day(12)}, start}},
		"suspended for good": {[]model.StatusChange{suspended, ended}, false, []period{{withdrawn, day(12)}, start}},
	} {
		lote, err := change(t, "pid-providers", c.changes...)
		if err != nil || (len(lote.TrustedEntitiesList) == 1) != c.listed {
			t.Errorf("%s PID provider: %d entities, %v", name, len(lote.TrustedEntitiesList), err)
		}
		lote, err = change(t, "pub-eaa-providers", c.changes...)
		if err != nil || len(lote.TrustedEntitiesList) != 1 {
			t.Fatalf("%s PuB-EAA provider: %v", name, err)
		}
		s := lote.TrustedEntitiesList[0].TrustedEntityServices[0]
		all := append([]model.ServiceInformation{s.ServiceInformation}, s.ServiceHistory...)
		if len(all) != len(c.want) {
			t.Fatalf("%s: %d statuses, want %d", name, len(all), len(c.want))
		}
		for i, got := range all {
			if got.ServiceStatus != c.want[i].status || !got.StatusStartingTime.Equal(c.want[i].since) {
				t.Errorf("%s, %d: %s since %v", name, i, got.ServiceStatus, got.StatusStartingTime)
			}
			if id := got.ServiceDigitalIdentity; (len(id.X509Certificates) == 1) != (i == 0) || (len(id.X509SKIs) == 1) != (i > 0) {
				t.Errorf("%s, %d: identity %+v", name, i, id)
			}
		}
		info := &lote.ListAndSchemeInformation
		info.LoTESequenceNumber, info.ListIssueDateTime, info.NextUpdate = 1, model.Time{Time: day(20)}, model.Time{Time: day(21)}
		raw, err := json.Marshal(model.Document{LoTE: lote})
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(raw); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStatusChangesThatCannotBe(t *testing.T) {
	suspended := model.StatusChange{Status: model.StatusSuspended, Since: day(12), Reason: "x"}
	reinstated := model.StatusChange{Status: model.StatusReinstated, Since: day(14), Reason: "x"}
	for name, changes := range map[string][]model.StatusChange{
		"unknown status":          {{Status: "gone", Since: day(12), Reason: "x"}},
		"no date":                 {{Status: model.StatusSuspended, Reason: "x"}},
		"no reason":               {{Status: model.StatusSuspended, Since: day(12)}},
		"in the future":           {{Status: model.StatusSuspended, Since: time.Now().Add(time.Hour), Reason: "x"}},
		"not in order":            {{Status: model.StatusSuspended, Since: day(15), Reason: "x"}, reinstated},
		"reinstated at the start": {reinstated},
		"suspended twice":         {suspended, {Status: model.StatusSuspended, Since: day(13), Reason: "x"}},
		"back from withdrawn":     {{Status: model.StatusWithdrawn, Since: day(12), Reason: "x"}, reinstated},
		"a service that starts while it is suspended": {{Status: model.StatusSuspended, Since: day(10), Reason: "x"}, reinstated},
	} {
		if _, err := change(t, "pub-eaa-providers", changes...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
