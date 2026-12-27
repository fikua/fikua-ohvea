package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

const (
	defaultLimit = 20
	maxLimit     = 100
)

var (
	checkParams = []string{"serviceIdentifier", "identifier", "intendedUseIdentifier", "credentialFormat", "credentialMeta", "claimPath", "policy"}
	listParams  = append(slices.Clone(checkParams), "legalName", "tradeName", "entitlement", "providedAttestation",
		"usesIntermediary", "isIntermediary", "limit", "cursor")
)

// parse reads the query string. An unknown, repeated or empty parameter is an
// error: if it were ignored, the answer would look like a full match.
func parse(rawQuery string, allowed []string) (url.Values, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("the query string is not valid")
	}
	for name, v := range values {
		if !slices.Contains(allowed, name) {
			return nil, fmt.Errorf("unknown parameter; the parameters are: %s", strings.Join(allowed, ", "))
		}
		if len(v) != 1 || v[0] == "" {
			return nil, fmt.Errorf("%s needs one value", name)
		}
	}
	return values, nil
}

func parseList(rawQuery string) (q register.Query, limit int, after string, err error) {
	v, err := parse(rawQuery, listParams)
	if err != nil {
		return q, 0, "", err
	}
	use, err := parseUse(v)
	if err != nil {
		return q, 0, "", err
	}
	q = register.Query{
		Identifier:          v.Get("identifier"),
		LegalName:           v.Get("legalName"),
		TradeName:           v.Get("tradeName"),
		Policy:              v.Get("policy"),
		ServiceIdentifier:   v.Get("serviceIdentifier"),
		Entitlement:         v.Get("entitlement"),
		ProvidedAttestation: v.Get("providedAttestation"),
		UsesIntermediary:    v.Get("usesIntermediary"),
		Use:                 use,
	}
	switch v.Get("isIntermediary") {
	case "":
	case "true", "false":
		b := v.Get("isIntermediary") == "true"
		q.IsIntermediary = &b
	default:
		return q, 0, "", errors.New("isIntermediary is true or false")
	}
	limit = defaultLimit
	if s := v.Get("limit"); s != "" {
		limit, err = strconv.Atoi(s)
		if err != nil || limit < 1 || limit > maxLimit {
			return q, 0, "", fmt.Errorf("limit is a number from 1 to %d", maxLimit)
		}
	}
	if s := v.Get("cursor"); s != "" {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return q, 0, "", errors.New("the cursor is not valid")
		}
		after = string(raw)
	}
	return q, limit, after, nil
}

func encodeCursor(identifier string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(identifier))
}

type checkQuery struct {
	identifier, serviceIdentifier string
	use                           register.UseQuery
}

func parseCheck(rawQuery string) (checkQuery, error) {
	v, err := parse(rawQuery, checkParams)
	if err != nil {
		return checkQuery{}, err
	}
	// "Is anything registered?" is always true: more likely a client error.
	if len(v) == 0 {
		return checkQuery{}, errors.New("at least one parameter is needed")
	}
	use, err := parseUse(v)
	if err != nil {
		return checkQuery{}, err
	}
	use.PrivacyPolicy = v.Get("policy")
	return checkQuery{identifier: v.Get("identifier"), serviceIdentifier: v.Get("serviceIdentifier"), use: use}, nil
}

func parseUse(v url.Values) (register.UseQuery, error) {
	q := register.UseQuery{
		IntendedUseIdentifier: v.Get("intendedUseIdentifier"),
		CredentialFormat:      v.Get("credentialFormat"),
		CredentialMeta:        v.Get("credentialMeta"),
	}
	// A "+" that is not percent-encoded arrives as a space (TS5, clause 3.1.2).
	// Say it, instead of an answer without matches.
	if f := q.CredentialFormat; f != "" && f != model.FormatSDJWT && f != model.FormatMDoc {
		return q, fmt.Errorf("credentialFormat is %s or %s; write the + as %%2B", model.FormatSDJWT, model.FormatMDoc)
	}
	path, err := parseClaimPath(v.Get("claimPath"))
	q.ClaimPath = path
	return q, err
}

// parseClaimPath reads the name of a claim ("birthdate") or, for a longer
// path, its JSON array (["address","country"]). TS5 gives only an example of
// the first form.
func parseClaimPath(s string) ([]any, error) {
	if s == "" {
		return nil, nil
	}
	if !strings.HasPrefix(s, "[") {
		return []any{s}, nil
	}
	var path []any
	if err := json.Unmarshal([]byte(s), &path); err != nil || len(path) == 0 {
		return nil, errors.New("claimPath is the name of a claim or a JSON array")
	}
	return path, nil
}
