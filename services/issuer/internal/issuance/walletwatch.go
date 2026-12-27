package issuance

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// walletCheckInterval: TS3 §2.4.3 asks for a check every 24 hours at least. With
// four a day, a provider that is down for some hours does not break the limit.
const walletCheckInterval = 6 * time.Hour

// CheckStatus asks a Wallet Provider for the status of an attestation
// (walletunit.Checker).
type CheckStatus func(ctx context.Context, status walletunit.Status) error

// WatchWallets revokes the credentials whose wallet was revoked, at once and
// then every walletCheckInterval, until ctx ends (ARF 3.0 WURevocation_18,
// VCR_07c).
func (s *Service) WatchWallets(ctx context.Context, check CheckStatus) {
	tick := time.NewTicker(walletCheckInterval)
	defer tick.Stop()
	for {
		s.checkWallets(ctx, check, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Service) checkWallets(ctx context.Context, check CheckStatus, now time.Time) {
	wallets, err := s.issuances.WalletsToCheck(ctx, now)
	if err != nil {
		slog.ErrorContext(ctx, "wallets not checked", telemetry.ErrorAttrs("wallets.check", err)...)
		return
	}
	unknown := 0
	for recordID, statuses := range wallets {
		for _, status := range statuses {
			err := check(ctx, status)
			if errors.Is(err, walletunit.ErrRevoked) {
				if err := s.RevokeCredential(recordID); err != nil {
					slog.ErrorContext(ctx, "credential of a revoked wallet not revoked", telemetry.ErrorAttrs("wallets.revoke", err)...)
				} else {
					audit.CredentialRevokedWithWallet(ctx, recordID)
				}
				break
			}
			if err != nil {
				unknown++
			}
		}
	}
	if unknown > 0 {
		slog.ErrorContext(ctx, "the status of some wallets is not known", "error.type", "wallets.unavailable", "count", unknown)
	}
}
