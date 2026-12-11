package schema_test

import (
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/schema"
)

const minimal = `{"LoTE":{"ListAndSchemeInformation":{"LoTEVersionIdentifier":1,"LoTESequenceNumber":1,
"SchemeOperatorName":[{"lang":"en","value":"Op"}],"ListIssueDateTime":"2026-12-11T10:00:00Z","NextUpdate":"2027-06-11T10:00:00Z"}}}`

func TestValidate(t *testing.T) {
	if err := schema.Validate([]byte(minimal)); err != nil {
		t.Fatalf("a minimal LoTE does not validate: %v", err)
	}
	tests := map[string]string{
		"not json":            `{`,
		"missing operator":    strings.Replace(minimal, `"SchemeOperatorName":[{"lang":"en","value":"Op"}],`, ``, 1),
		"bad date":            strings.Replace(minimal, `2026-12-11T10:00:00Z`, `yesterday`, 1),
		"unknown field":       strings.Replace(minimal, `"LoTESequenceNumber":1,`, `"LoTESequenceNumber":1,"Extra":1,`, 1),
		"sequence not int":    strings.Replace(minimal, `"LoTESequenceNumber":1`, `"LoTESequenceNumber":"1"`, 1),
		"no LoTE":             `{}`,
		"bad certificate b64": `{"LoTE":{"ListAndSchemeInformation":{"LoTEVersionIdentifier":1,"LoTESequenceNumber":1,"SchemeOperatorName":[{"lang":"en","value":"Op"}],"ListIssueDateTime":"2026-12-11T10:00:00Z","NextUpdate":"2027-06-11T10:00:00Z"},"TrustedEntitiesList":[{"TrustedEntityInformation":{"TEName":[{"lang":"en","value":"E"}],"TEAddress":{"TEPostalAddress":[{"lang":"en","StreetAddress":"s","Country":"ES"}],"TEElectronicAddress":[{"lang":"en","uriValue":"mailto:a@b.c"}]},"TEInformationURI":[{"lang":"en","uriValue":"https://e.example/"}]},"TrustedEntityServices":[{"ServiceInformation":{"ServiceName":[{"lang":"en","value":"S"}],"ServiceDigitalIdentity":{"X509Certificates":[{"val":"***"}]}}}]}]}}`,
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if err := schema.Validate([]byte(doc)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
