package issuance

import (
	"crypto/rand"
	"errors"
	"math/big"
	"time"
)

// StatusListSize is the number of entries of the status list, used or not. It
// is fixed, and much larger than what this issuer issues: the list says
// nothing about how many credentials there are (ARF 3.0 VCR_18). It is two
// bits per entry, 256 KiB, and a few hundred bytes compressed.
const StatusListSize = 1 << 20

// allocateTries is how many random indexes an allocation tries. With half of
// the list in use, all of them fail once in 2^32.
const allocateTries = 32

// firstIdx leaves the start of the list to the counter of 0.1.26. After a
// rollback, that version goes on counting: an index that is taken would stop
// every issuance.
const firstIdx = 1 << 16

var errStatusListFull = errors.New("no free index found in the status list")

// randomIdx is an index of the list, so that it tells nothing about the
// credential nor the order of issuance (ARF 3.0 VCR_17).
func randomIdx() (int64, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(StatusListSize-firstIdx))
	if err != nil {
		return 0, err
	}
	return firstIdx + n.Int64(), nil
}

// Status list values, per draft-ietf-oauth-status-list-21 §7.1's registry
// — only VALID and INVALID are ever set by this issuer today; SUSPENDED is
// defined for completeness but no revoke-adjacent action sets it (EUDI ARF
// VCR_01 recommends revoking rather than suspending).
const (
	StatusValid     uint8 = 0x00
	StatusInvalid   uint8 = 0x01
	StatusSuspended uint8 = 0x02
)

// StatusListStore persists the IETF Token Status List's bit allocation:
// which issuance record owns which idx, and that idx's current status
// value. Implemented by both the in-memory Store and PostgresStore,
// mirroring RecordStore's split.
type StatusListStore interface {
	// AllocateIdx gives one credential of issuanceRecordID a random free
	// idx, kept until expires. Each credential gets its own, also in another
	// format of the same record: a shared idx would link them (ARF 3.0
	// ISSU_35). It starts with the status of the record's other credentials,
	// so a revoked record never gets a valid one.
	AllocateIdx(issuanceRecordID string, expires time.Time) (idx int64, err error)
	// SetStatus updates every entry of issuanceRecordID. ok is false if the
	// record has none.
	SetStatus(issuanceRecordID string, value uint8) (ok bool)
	// StatusOf is the status value of issuanceRecordID's credentials. ok is
	// false if the record has no entry (e.g. the credential was issued before
	// this feature shipped, or is still in draft).
	StatusOf(issuanceRecordID string) (value uint8, ok bool)
	// AllEntries returns every allocated idx and its current status
	// value, for building the status list bitstring.
	AllEntries() (map[int64]uint8, error)
}
