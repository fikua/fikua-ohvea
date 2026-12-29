package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/config"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/units"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

// A limit that does not arrive is the one of another deployment.
func TestTheServiceGetsItsConfiguration(t *testing.T) {
	got := reflect.ValueOf(serviceConfig(config.Config{
		BaseURL: "b", WalletURL: "w", WalletName: "n", RefusedVersions: []string{"1"}, MaxKeys: 7, MaxNewUnits: 8, MaxNetworkKeys: 9, WSCDPin: "p",
	}))
	for i := range got.NumField() {
		if got.Field(i).IsZero() {
			t.Errorf("%s is not set", got.Type().Field(i).Name)
		}
	}
}

// The process takes back the keys of the unused wallets by itself, again and again.
func TestTheProcessReclaims(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := walletprovider.NewSigningKey(private, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	device, err := wscd.NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := units.NewMemory()
		cfg := config.Config{WalletURL: "https://wallet.example", MaxKeys: 9, MaxNewUnits: 9, MaxNetworkKeys: 9}
		service, err := walletprovider.NewService(serviceConfig(cfg), key, store, device)
		if err != nil {
			t.Fatal(err)
		}
		if start(ctx, cfg, service, nil) == nil {
			t.Fatal("no API")
		}
		for _, id := range []string{"first", "second"} {
			if err := store.CreateUnit(ctx, units.Unit{ID: id, CreatedAt: time.Now(), LastSeen: time.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := store.AddKeys(ctx, id, []units.Key{{ID: id, UnitID: id}}, units.Limits{Unit: 9, All: 9}); err != nil {
				t.Fatal(err)
			}
			for _, day := range []struct{ days, keys int }{{89, 1}, {2, 0}} {
				time.Sleep(time.Duration(day.days) * 24 * time.Hour)
				synctest.Wait()
				if c, err := store.CountKeys(ctx, id, time.Time{}); err != nil || c.Unit != day.keys {
					t.Errorf("%s, %d days more: %+v, %v", id, day.days, c, err)
				}
			}
		}
	})
}
