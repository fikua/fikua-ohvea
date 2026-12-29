package main

import (
	"slices"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/config"
)

func TestThePadroTakesTheWalletsOfTheConfiguration(t *testing.T) {
	cfg := config.Config{PIDLoginClientID: "issuer", PIDLoginWallets: []string{"https://wallet.example"}}
	if got := identifyByPID(cfg)[padroScheme]; !slices.Equal(got.Wallets, cfg.PIDLoginWallets) || got.Login == nil || got.Register == nil {
		t.Errorf("%+v", got)
	}
	if got := identifyByPID(config.Config{}); got != nil {
		t.Errorf("without a client: %v", got)
	}
}
