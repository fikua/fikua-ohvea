package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// statusNotified is the only service status of the list of PuB-EAA providers
// that makes a service usable (TS 119 602, Annex H). The other lists have no
// service status.
const statusNotified = "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified"

// list is what this package uses of a LoTE.
type list struct {
	sequence   int
	nextUpdate time.Time
	issuers    []Issuer
}

// loteDocument declares the fields of the JSON binding of TS 119 602 (Annex
// A) that this package reads.
type loteDocument struct {
	LoTE struct {
		ListAndSchemeInformation struct {
			LoTESequenceNumber int       `json:"LoTESequenceNumber"`
			NextUpdate         time.Time `json:"NextUpdate"`
		} `json:"ListAndSchemeInformation"`
		TrustedEntitiesList []struct {
			TrustedEntityInformation struct {
				TEName []struct {
					Value string `json:"value"`
				} `json:"TEName"`
			} `json:"TrustedEntityInformation"`
			TrustedEntityServices []struct {
				ServiceInformation struct {
					ServiceTypeIdentifier  string `json:"ServiceTypeIdentifier"`
					ServiceStatus          string `json:"ServiceStatus"`
					ServiceDigitalIdentity struct {
						X509Certificates []struct {
							Val string `json:"val"`
						} `json:"X509Certificates"`
					} `json:"ServiceDigitalIdentity"`
				} `json:"ServiceInformation"`
			} `json:"TrustedEntityServices"`
		} `json:"TrustedEntitiesList"`
	} `json:"LoTE"`
}

// parseList checks the signature of a LoTE (compact JAdES) with the key of
// signer, never with a certificate that the list brings, and its validity.
func parseList(compact []byte, signer *x509.Certificate, now time.Time) (list, error) {
	key, ok := signer.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return list{}, fmt.Errorf("the key of the list signer is %T, not EC", signer.PublicKey)
	}
	if now.Before(signer.NotBefore) || now.After(signer.NotAfter) {
		return list{}, errors.New("the certificate of the list signer is not valid now")
	}
	payload, err := jws.Verify(bytes.TrimSpace(compact), jws.WithKey(jwa.ES256(), key))
	if err != nil {
		return list{}, errors.New("the signature is not of the list signer")
	}

	var doc loteDocument
	if err := json.Unmarshal(payload, &doc); err != nil {
		return list{}, fmt.Errorf("parsing the list: %w", err)
	}
	info := doc.LoTE.ListAndSchemeInformation
	if !now.Before(info.NextUpdate) {
		return list{}, fmt.Errorf("the list expired on %s", info.NextUpdate.Format(time.RFC3339))
	}

	out := list{sequence: info.LoTESequenceNumber, nextUpdate: info.NextUpdate}
	for _, entity := range doc.LoTE.TrustedEntitiesList {
		var issuer Issuer
		if names := entity.TrustedEntityInformation.TEName; len(names) > 0 {
			issuer.Name = names[0].Value
		}
		for _, s := range entity.TrustedEntityServices {
			service := s.ServiceInformation
			if service.ServiceStatus != "" && service.ServiceStatus != statusNotified {
				continue
			}
			var certs []*x509.Certificate
			for _, c := range service.ServiceDigitalIdentity.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(c.Val)
				if err != nil {
					return list{}, fmt.Errorf("certificate of %q: %w", issuer.Name, err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return list{}, fmt.Errorf("certificate of %q: %w", issuer.Name, err)
				}
				certs = append(certs, cert)
			}
			switch {
			case strings.HasSuffix(service.ServiceTypeIdentifier, "/Issuance"):
				issuer.issuance = append(issuer.issuance, certs...)
			case strings.HasSuffix(service.ServiceTypeIdentifier, "/Revocation"):
				issuer.revocation = append(issuer.revocation, certs...)
			}
		}
		out.issuers = append(out.issuers, issuer)
	}
	return out, nil
}
