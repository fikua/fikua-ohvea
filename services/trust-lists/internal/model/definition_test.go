package model

import (
	"maps"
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

func TestAnEntityGetsAnIdentifier(t *testing.T) {
	entities := []EntityDef{{Name: "A", StatusChanges: []StatusChange{{Status: StatusSuspended, Since: at(5)}}}}
	published, err := StatusDates(nil).Next(entities, at(8), false)
	if err != nil {
		t.Fatal(err)
	}
	entities[0].OrganizationIdentifier = "VATES-1"
	next, err := published.Next(entities, at(20), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := next.Apply(entities)[0].StatusChanges[0].Since; !got.Equal(at(8)) {
		t.Errorf("the published date changed: %v", got)
	}
	// The store has the keys of every version, also the first one.
	maps.Copy(next, published)
	if again, err := next.Next(entities, at(21), false); err != nil || !again.Apply(entities)[0].StatusChanges[0].Since.Equal(at(8)) {
		t.Errorf("%v, %v", again, err)
	}
	// Then it can have another name.
	entities[0].Name = "B"
	if again, err := next.Next(entities, at(21), false); err != nil || !again.Apply(entities)[0].StatusChanges[0].Since.Equal(at(8)) {
		t.Errorf("a new name: %v, %v", again, err)
	}
	entities[0].StatusChanges = nil
	if _, err := next.Next(entities, at(22), false); err == nil {
		t.Error("a published change was deleted")
	}
	// An entity without identifier keeps its name for itself.
	line := []StatusChange{{Status: StatusSuspended, Since: at(5)}}
	two := []EntityDef{{Name: "A", OrganizationIdentifier: "VATES-1", StatusChanges: line}, {Name: "A", StatusChanges: line}}
	dates, err := published.Next(two, at(20), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := dates.Apply(two); !got[0].StatusChanges[0].Since.Equal(at(20)) || !got[1].StatusChanges[0].Since.Equal(at(8)) {
		t.Errorf("%+v", got)
	}
}

// Two entries with one name and the same line: neither takes the date of the other.
func TestTwoEntriesWithTheSameName(t *testing.T) {
	line := []StatusChange{{Status: StatusSuspended, Since: at(5)}}
	plain, named := EntityDef{Name: "A", StatusChanges: line}, EntityDef{Name: "A", OrganizationIdentifier: "VATES-2", StatusChanges: line}
	published, err := StatusDates(nil).Next([]EntityDef{plain}, at(8), false)
	if err != nil {
		t.Fatal(err)
	}
	if published, err = published.Next([]EntityDef{plain, named}, at(20), false); err != nil {
		t.Fatal(err)
	}
	if _, err := published.Next([]EntityDef{named}, at(21), false); err == nil {
		t.Error("the first entry was deleted")
	}

	// The second entry without identifier gets one.
	both := []EntityDef{plain, plain}
	if published, err = StatusDates(nil).Next(both[:1], at(8), false); err != nil {
		t.Fatal(err)
	}
	if published, err = published.Next(both, at(20), false); err != nil {
		t.Fatal(err)
	}
	both[1] = named
	next, err := published.Next(both, at(21), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := next.Apply(both); !got[0].StatusChanges[0].Since.Equal(at(8)) || !got[1].StatusChanges[0].Since.Equal(at(20)) {
		t.Errorf("%+v", got)
	}
}

// A withdrawn entity that is notified again is another entry.
func TestTwoEntriesWithTheSameIdentifier(t *testing.T) {
	line := []StatusChange{{Status: StatusWithdrawn, Since: at(5)}}
	old, again := EntityDef{Name: "A", OrganizationIdentifier: "VATES-1", StatusChanges: line}, EntityDef{Name: "A", OrganizationIdentifier: "VATES-1"}
	published, err := StatusDates(nil).Next([]EntityDef{old, again}, at(8), false)
	if err != nil {
		t.Fatal(err)
	}
	again.StatusChanges = line
	both := []EntityDef{old, again}
	next, err := published.Next(both, at(20), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := next.Apply(both); !got[0].StatusChanges[0].Since.Equal(at(8)) || !got[1].StatusChanges[0].Since.Equal(at(20)) {
		t.Errorf("%+v", got)
	}
	if _, err := next.Next(both[1:], at(21), false); err == nil {
		t.Error("the first entry was deleted")
	}
}
