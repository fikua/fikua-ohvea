package build

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"path"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
)

// Catalog is what lists.yaml defines.
type Catalog struct {
	Operator model.SchemeOperator
	Lists    []model.ListDef
	// National is the trusted list of qualified providers; nil without one.
	National *model.NationalList
}

type yamlFile struct {
	SchemeOperator yamlOperator `yaml:"scheme_operator"`
	Lists          []yamlList   `yaml:"lists"`
	NationalList   *struct {
		Title     string       `yaml:"title"`
		Operator  yamlOperator `yaml:"operator"`
		Providers []yamlEntity `yaml:"providers"`
	} `yaml:"national_list"`
}

type yamlOperator struct {
	Name              string      `yaml:"name"`
	Territory         string      `yaml:"territory"`
	Email             string      `yaml:"email"`
	Website           string      `yaml:"website"`
	Address           yamlAddress `yaml:"address"`
	SignerCertificate string      `yaml:"signer_certificate"`
	LegalNotice       string      `yaml:"legal_notice"`
}

type yamlAddress struct {
	Street     string `yaml:"street"`
	Locality   string `yaml:"locality"`
	PostalCode string `yaml:"postal_code"`
	Country    string `yaml:"country"`
}

type yamlList struct {
	Name     string       `yaml:"name"`
	Kind     string       `yaml:"kind"`
	Profile  string       `yaml:"profile"`
	Title    string       `yaml:"title"`
	Entities []yamlEntity `yaml:"entities"`
}

type yamlEntity struct {
	Name                   string             `yaml:"name"`
	OrganizationIdentifier string             `yaml:"organization_identifier"`
	Country                string             `yaml:"country"`
	Address                yamlAddress        `yaml:"address"`
	Email                  string             `yaml:"email"`
	Phone                  string             `yaml:"phone"`
	InformationURLs        []string           `yaml:"information_urls"`
	LawReference           string             `yaml:"law_reference"`
	Services               []yamlService      `yaml:"services"`
	StatusChanges          []yamlStatusChange `yaml:"status_changes"`
}

type yamlStatusChange struct {
	Status string    `yaml:"status"`
	Since  time.Time `yaml:"since"`
	Reason string    `yaml:"reason"`
}

type yamlService struct {
	Type               string    `yaml:"type"`
	Name               string    `yaml:"name"`
	Certificate        string    `yaml:"certificate"`
	StatusStartingTime time.Time `yaml:"status_starting_time"`
}

// LoadYAML reads lists.yaml (name inside fsys) and the certificate files it
// points to, relative to the folder of the YAML file. It does not check the
// entities against their certificates: New does.
func LoadYAML(fsys fs.FS, name string) (Catalog, error) {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return Catalog{}, fmt.Errorf("build: reading %s: %w", name, err)
	}
	var f yamlFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return Catalog{}, fmt.Errorf("build: parsing %s: %w", name, err)
	}
	dir := path.Dir(name)
	loadCert := func(file string) (*x509.Certificate, error) {
		return readCertificate(fsys, path.Join(dir, file))
	}

	o := f.SchemeOperator
	signer, err := loadCert(o.SignerCertificate)
	if err != nil {
		return Catalog{}, fmt.Errorf("build: scheme operator signer certificate: %w", err)
	}
	cat := Catalog{Operator: o.model()}
	cat.Operator.Signer = signer
	for _, l := range f.Lists {
		def := model.ListDef{Name: l.Name, Kind: model.Kind(l.Kind), Profile: l.Profile, Title: l.Title}
		if def.Kind == "" {
			def.Kind = model.KindLoTEJSON
		}
		for _, e := range l.Entities {
			ent, err := e.model(loadCert)
			if err != nil {
				return Catalog{}, fmt.Errorf("build: list %q: %w", l.Name, err)
			}
			def.Entities = append(def.Entities, ent)
		}
		cat.Lists = append(cat.Lists, def)
	}
	if n := f.NationalList; n != nil {
		national := model.NationalList{Title: n.Title, Operator: n.Operator.model()}
		if national.Operator.PolicyNotes == "" {
			national.Operator.PolicyNotes = o.LegalNotice
		}
		if n.Operator.SignerCertificate != "" {
			if national.Operator.Signer, err = loadCert(n.Operator.SignerCertificate); err != nil {
				return Catalog{}, fmt.Errorf("build: national list signer certificate: %w", err)
			}
		}
		for _, e := range n.Providers {
			ent, err := e.model(loadCert)
			if err != nil {
				return Catalog{}, fmt.Errorf("build: national list: %w", err)
			}
			national.Providers = append(national.Providers, ent)
		}
		cat.National = &national
	}
	return cat, nil
}

func (o yamlOperator) model() model.SchemeOperator {
	return model.SchemeOperator{Name: o.Name, Territory: o.Territory, Email: o.Email, Website: o.Website, Address: o.Address.model(), PolicyNotes: o.LegalNotice}
}

func (e yamlEntity) model(loadCert func(string) (*x509.Certificate, error)) (model.EntityDef, error) {
	ent := model.EntityDef{
		Name: e.Name, OrganizationIdentifier: e.OrganizationIdentifier, Country: e.Country,
		Address: e.Address.model(), Email: e.Email, Phone: e.Phone,
		InformationURLs: e.InformationURLs, LawReference: e.LawReference,
	}
	for _, c := range e.StatusChanges {
		ent.StatusChanges = append(ent.StatusChanges, model.StatusChange{Status: c.Status, Since: c.Since.UTC(), Reason: c.Reason})
	}
	for _, s := range e.Services {
		c, err := loadCert(s.Certificate)
		if err != nil {
			return model.EntityDef{}, fmt.Errorf("entity %q, service %q: %w", e.Name, s.Name, err)
		}
		ent.Services = append(ent.Services, model.ServiceDef{
			Kind: model.ServiceKind(s.Type), Name: s.Name, Certificate: c, StatusStartingTime: s.StatusStartingTime.UTC(),
		})
	}
	return ent, nil
}

func (a yamlAddress) model() model.Address {
	return model.Address{Street: a.Street, Locality: a.Locality, PostalCode: a.PostalCode, Country: a.Country}
}

func readCertificate(fsys fs.FS, file string) (*x509.Certificate, error) {
	raw, err := fs.ReadFile(fsys, file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no PEM certificate", file)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}
