package model

import (
	"slices"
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
	next := func(d StatusDates, day int, first bool) StatusDates {
		t.Helper()
		out, err := d.Next(entities, at(day), first)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	since := func(d StatusDates) (days []int) {
		for _, c := range d.Apply(entities)[0].StatusChanges {
			days = append(days, c.Since.Day())
		}
		return days
	}
	add := func(status string, day int) {
		entities[0].StatusChanges = append(entities[0].StatusChanges, StatusChange{Status: status, Since: at(day)})
	}
	first := next(nil, 8, true)
	if got := since(first); !slices.Equal(got, []int{5}) {
		t.Errorf("the first version of a list: %v", got)
	}
	add(StatusReinstated, 9)
	second := next(first, 10, false)
	add(StatusSuspended, 11) // the second one is not the first one
	third := next(second, 12, false)
	if got := since(next(third, 20, false)); !slices.Equal(got, []int{5, 10, 12}) {
		t.Errorf("%v", got)
	}
	if !entities[0].StatusChanges[1].Since.Equal(at(9)) {
		t.Error("the definition changed")
	}

	entities[0].StatusChanges[1].Since = at(10)
	if _, err := third.Next(entities, at(20), false); err == nil {
		t.Error("the date of a published change was edited")
	}
	entities[0].StatusChanges = entities[0].StatusChanges[:1]
	if _, err := third.Next(entities, at(20), false); err == nil {
		t.Error("a published change was deleted")
	}
	entities[0].OrganizationIdentifier = "VATES-1"
	named, err := StatusDates(nil).Next(entities, at(20), true)
	if err != nil {
		t.Fatal(err)
	}
	entities[0].Name = "A, with another name"
	if _, err := named.Next(entities, at(21), false); err != nil {
		t.Error(err)
	}
}
