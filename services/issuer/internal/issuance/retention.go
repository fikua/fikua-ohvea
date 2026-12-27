package issuance

import (
	"context"
	"log/slog"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// How long the issuer keeps the subject's data (RGPD art. 5.1.e, ARF 3.0
// ISSU_35b). The privacy policy of ohvea.fikua.com (web/landing/legal.js)
// publishes these two limits: change both together.
const (
	// IssuedDataLimit: the data of an issued credential.
	IssuedDataLimit = time.Hour
	// SubjectDataLimit: any other data, for example an offer nobody accepted.
	SubjectDataLimit = 24 * time.Hour

	// purgeInterval is the time between purges. Each limit counts it, so the
	// data is gone before the published time.
	purgeInterval = 5 * time.Minute

	// issuedGrace lets the wallet ask again with the same access token, for a
	// retry or for the other format, before the data goes.
	issuedGrace = 2 * oauth2.AccessTokenTTL
)

// SubjectDataPurger deletes the subject's data of old records.
type SubjectDataPurger interface {
	// PurgeSubjectData empties the data of the records issued before
	// issuedBefore and of any other record created before createdBefore, and
	// deletes the records created before createdBefore that have no status
	// list entry and no sealed data for a reissue. A record with an entry
	// stays, without data: it ties a credential to its entry, to revoke it.
	// It returns how many records lost their data.
	PurgeSubjectData(ctx context.Context, issuedBefore, createdBefore time.Time) (int64, error)
	// PurgeExpiredStatuses deletes the status list entries of the credentials
	// that expired before now, and the records left without any: nobody asks
	// for the status of an expired credential (ARF 3.0 ISSU_35b). It returns
	// how many entries it deleted.
	PurgeExpiredStatuses(ctx context.Context, now time.Time) (int64, error)
	// PurgeReissueData deletes the sealed data whose time (ReissueLimit) ended
	// before now.
	PurgeReissueData(ctx context.Context, now time.Time) error
}

// PurgeLoop purges at once and then every purgeInterval, until ctx ends.
func PurgeLoop(ctx context.Context, store SubjectDataPurger) {
	tick := time.NewTicker(purgeInterval)
	defer tick.Stop()
	for {
		purge(ctx, store, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func purge(ctx context.Context, store SubjectDataPurger, now time.Time) {
	if err := store.PurgeReissueData(ctx, now); err != nil {
		slog.ErrorContext(ctx, "sealed subject data not purged", telemetry.ErrorAttrs("retention.purge", err)...)
	}
	n, err := store.PurgeSubjectData(ctx, now.Add(-issuedGrace), now.Add(purgeInterval-SubjectDataLimit))
	if err != nil {
		slog.ErrorContext(ctx, "subject data not purged", telemetry.ErrorAttrs("retention.purge", err)...)
		return
	}
	if n > 0 {
		slog.InfoContext(ctx, "subject data purged", "records", n)
	}
	n, err = store.PurgeExpiredStatuses(ctx, now)
	if err != nil {
		slog.ErrorContext(ctx, "expired statuses not purged", telemetry.ErrorAttrs("retention.purge", err)...)
		return
	}
	if n > 0 {
		slog.InfoContext(ctx, "expired statuses purged", "entries", n)
	}
}
