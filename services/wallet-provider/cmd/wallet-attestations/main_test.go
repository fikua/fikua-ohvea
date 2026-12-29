package main

import (
	"reflect"
	"testing"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/config"
)

// A limit that does not arrive is the one of another deployment.
func TestTheServiceGetsItsConfiguration(t *testing.T) {
	got := reflect.ValueOf(serviceConfig(config.Config{
		BaseURL: "b", WalletURL: "w", WalletName: "n", RefusedVersions: []string{"1"}, MaxKeys: 7, MaxNewUnits: 8,
	}))
	for i := range got.NumField() {
		if got.Field(i).IsZero() {
			t.Errorf("%s is not set", got.Type().Field(i).Name)
		}
	}
}
