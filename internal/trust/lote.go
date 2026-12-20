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

// statusNotified ends the only service status of the list of PuB-EAA
// providers that makes a service usable (TS 119 602, Annex H). The other
// lists have no service status.
const statusNotified = "/SvcStatus/notified"

// list is what this package uses of a LoTE.
type list struct {
	sequence   int
	nextUpdate time.Time
	providers  []Provider
}

// loteDocument declares the fields of the JSON binding of TS 119 602 (Annex
// A) that this package reads.
type loteDocument struct {
	LoTE struct {
		ListAndSchemeInformation struct {
			LoTESequenceNumber int       `json:"LoTESequenceNumber"`
			NextUpdate         time.Time `json:"NextUpdate"`
		} `json:"ListAndSchemeInformation"`
		TrustedEntitiesList []loteEntity `json:"TrustedEntitiesList"`
	} `json:"LoTE"`
}

type loteEntity struct {
	TrustedEntityInformation struct {
		TEName []struct {
			Value string `json:"value"`
		} `json:"TEName"`
	} `json:"TrustedEntityInformation"`
	TrustedEntityServices []struct {
		ServiceInformation loteService `json:"ServiceInformation"`
	} `json:"TrustedEntityServices"`
}

type loteService struct {
	ServiceTypeIdentifier  string `json:"ServiceTypeIdentifier"`
	ServiceStatus          string `json:"ServiceStatus"`
	ServiceDigitalIdentity struct {
		X509Certificates []struct {
			Val string `json:"val"`
		} `json:"X509Certificates"`
	} `json:"ServiceDigitalIdentity"`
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
		provider, err := entity.provider()
		if err != nil {
			return list{}, err
		}
		out.providers = append(out.providers, provider)
	}
	return out, nil
}

// provider reads an entity with the certificates of its usable services.
func (e loteEntity) provider() (Provider, error) {
	var provider Provider
	if names := e.TrustedEntityInformation.TEName; len(names) > 0 {
		provider.Name = names[0].Value
	}
	for _, s := range e.TrustedEntityServices {
		service := s.ServiceInformation
		if service.ServiceStatus != "" && !strings.HasSuffix(service.ServiceStatus, statusNotified) {
			continue
		}
		certs, err := service.certificates()
		if err != nil {
			return Provider{}, fmt.Errorf("certificate of %q: %w", provider.Name, err)
		}
		switch {
		case strings.HasSuffix(service.ServiceTypeIdentifier, "/Issuance"):
			provider.issuance = append(provider.issuance, certs...)
		case strings.HasSuffix(service.ServiceTypeIdentifier, "/Revocation"):
			provider.revocation = append(provider.revocation, certs...)
		}
	}
	return provider, nil
}

func (s loteService) certificates() ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, c := range s.ServiceDigitalIdentity.X509Certificates {
		der, err := base64.StdEncoding.DecodeString(c.Val)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}
