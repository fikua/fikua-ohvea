// Package settings reads the environment variables that several services
// share: plain values, URLs and the access to Fikua Sign.
package settings

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// Reader returns the value of a variable, or def when it is empty.
type Reader func(key, def string) string

// NewReader reads with getenv (os.Getenv in main).
func NewReader(getenv func(string) string) Reader {
	return func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
}

// URL reads an http(s) URL.
func (get Reader) URL(key, def string) (string, error) {
	u := get(key, def)
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return "", fmt.Errorf("config: %s %q is not an http(s) URL", key, u)
	}
	return u, nil
}

// Sign is the access to Fikua Sign (CSC v2). It holds secrets: never log it.
type Sign struct {
	SignURL            string
	SignClientID       string
	SignClientSecret   string
	CredentialID       string
	CredentialPassword string

	// DevSigner signs with a throw-away key. Local runs only.
	DevSigner bool
}

// Sign reads the access to Fikua Sign. Without it, devVariable must be "1":
// the service then signs with a throw-away key.
func (get Reader) Sign(devVariable, defaultCredentialID string) (Sign, error) {
	return get.SignWith("FIKUA_DSS_", devVariable, defaultCredentialID)
}

// SignWith is Sign for a service with more than one key: prefix starts the
// names of the variables of this one. All of them are in the same Fikua Sign.
func (get Reader) SignWith(prefix, devVariable, defaultCredentialID string) (Sign, error) {
	s := Sign{
		SignURL:            get("FIKUA_DSS_URL", ""),
		SignClientID:       get(prefix+"CLIENT_ID", ""),
		SignClientSecret:   get(prefix+"CLIENT_SECRET", ""),
		CredentialID:       get(prefix+"CREDENTIAL_ID", defaultCredentialID),
		CredentialPassword: get(prefix+"CREDENTIAL_PASSWORD", ""),
		DevSigner:          get(devVariable, "") == "1",
	}
	if s.SignURL == "" {
		if s.DevSigner {
			return s, nil
		}
		return Sign{}, fmt.Errorf("config: no Fikua Sign configured (FIKUA_DSS_URL); set %s=1 to sign with a throw-away key in a local run", devVariable)
	}
	var missing []string
	for k, v := range map[string]string{
		prefix + "CLIENT_ID":           s.SignClientID,
		prefix + "CLIENT_SECRET":       s.SignClientSecret,
		prefix + "CREDENTIAL_PASSWORD": s.CredentialPassword,
	} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return Sign{}, fmt.Errorf("config: FIKUA_DSS_URL is set but %s are not", strings.Join(missing, ", "))
	}
	return s, nil
}

// UsesDevSigner says whether the throw-away key signs: only when Fikua Sign is
// not configured.
func (s Sign) UsesDevSigner() bool { return s.SignURL == "" && s.DevSigner }

// Client returns the client of Fikua Sign. Its calls are traced.
func (s Sign) Client() *cscclient.Client {
	return cscclient.New(cscclient.Config{
		HTTPClient:         telemetry.HTTPClient(15 * time.Second),
		BaseURL:            s.SignURL,
		ClientID:           s.SignClientID,
		ClientSecret:       s.SignClientSecret,
		CredentialID:       s.CredentialID,
		CredentialPassword: s.CredentialPassword,
	})
}
