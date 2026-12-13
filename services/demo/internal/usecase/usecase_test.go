package usecase

import (
	"testing"

	"github.com/fikua/fikua-ohvea/services/demo/internal/config"
)

func TestPaths(t *testing.T) {
	env := Env{Config: config.Config{BaseURL: "https://demo-api.example.test"}}
	if Prefix("pid-access") != "/cases/pid-access" ||
		env.CallbackURL("pid-access") != "https://demo-api.example.test/cases/pid-access/auth/callback" {
		t.Fatal(Prefix("pid-access"), env.CallbackURL("pid-access"))
	}
}
