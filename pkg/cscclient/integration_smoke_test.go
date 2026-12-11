package cscclient_test

import (
	"context"
	"crypto/sha256"
	"os"
	"testing"

	"github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// TestSmokeAgainstRealDSS exercises the full remote-signing path against a
// real Fikua DSS instance: fetch an access token, read the tenant's
// certificate chain, and sign a digest. It's skipped unless
// FIKUA_DSS_SMOKE_TEST=1 is set, since it makes live network calls and
// needs real tenant credentials — not something to run in CI by default.
func TestSmokeAgainstRealDSS(t *testing.T) {
	if os.Getenv("FIKUA_DSS_SMOKE_TEST") != "1" {
		t.Skip("set FIKUA_DSS_SMOKE_TEST=1 (and FIKUA_DSS_URL/CLIENT_ID/CLIENT_SECRET/CREDENTIAL_ID/CREDENTIAL_PASSWORD) to run")
	}

	client := cscclient.New(cscclient.Config{
		BaseURL:            os.Getenv("FIKUA_DSS_URL"),
		ClientID:           os.Getenv("FIKUA_DSS_CLIENT_ID"),
		ClientSecret:       os.Getenv("FIKUA_DSS_CLIENT_SECRET"),
		CredentialID:       os.Getenv("FIKUA_DSS_CREDENTIAL_ID"),
		CredentialPassword: os.Getenv("FIKUA_DSS_CREDENTIAL_PASSWORD"),
	})

	ctx := context.Background()
	signer, err := cscclient.NewSigner(ctx, client)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	leafDER, err := signer.LeafDER(ctx)
	if err != nil {
		t.Fatalf("LeafDER: %v", err)
	}
	if len(leafDER) == 0 {
		t.Fatal("expected a non-empty leaf certificate")
	}
	t.Logf("leaf certificate: %d bytes", len(leafDER))

	digest := sha256.Sum256([]byte("fikua-dss-csc-client-go smoke test"))
	sig, err := signer.Sign(nil, digest[:], nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) == 0 {
		t.Fatal("expected a non-empty signature")
	}
	t.Logf("signature: %d bytes", len(sig))
}
