package model

import (
	"testing"
	"time"
)

func at(day int) time.Time { return time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC) }

// A service that starts after a suspension ended has no part in it.
func TestTheHistoryStartsWithTheService(t *testing.T) {
	e := EntityDef{StatusChanges: []StatusChange{
		{Status: StatusSuspended, Since: at(5)}, {Status: StatusReinstated, Since: at(7)}, {Status: StatusWithdrawn, Since: at(15)},
	}}
	got := e.Periods(ServiceDef{StatusStartingTime: at(10)})
	if len(got) != 2 || got[0] != (Period{false, at(15)}) || got[1] != (Period{true, at(10)}) {
		t.Errorf("%+v", got)
	}
}

func TestStatusDates(t *testing.T) {
	entities := []EntityDef{{Name: "A", StatusChanges: []StatusChange{{Status: StatusSuspended, Since: at(5)}}}}
	first := StatusDates(nil).Next(entities, at(8), true)
	if got := first.Apply(entities)[0].StatusChanges[0].Since; !got.Equal(at(5)) {
		t.Errorf("the first version of a list: %v", got)
	}
	entities[0].StatusChanges = append(entities[0].StatusChanges, StatusChange{Status: StatusReinstated, Since: at(9)})
	second := first.Next(entities, at(10), false)
	changes := second.Next(entities, at(20), false).Apply(entities)[0].StatusChanges
	if !changes[0].Since.Equal(at(5)) || !changes[1].Since.Equal(at(10)) {
		t.Errorf("%+v", changes)
	}
	if !entities[0].StatusChanges[1].Since.Equal(at(9)) {
		t.Error("the definition changed")
	}
}
