// Package validity gives the dates of a credential.
package validity

import "time"

// Period returns the start and the end of a credential made at now. They are
// whole hours: the exact time would tell two verifiers that two credentials are
// of the same batch, so of the same person (ARF 3.0 ISSU_36). The credential
// never lives longer than life from now.
func Period(now time.Time, life time.Duration) (from, until time.Time) {
	from = now.UTC().Truncate(time.Hour)
	return from, from.Add(life)
}
