// Package xades signs and checks the enveloped XAdES Baseline B signature of a
// trusted list (ETSI TS 119 612 clause 5.7.1 and annex B): exclusive
// canonicalization, SHA-256 and ES256.
package xades

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// The identifiers of the algorithms: registered names, not locations.
const (
	nsDS    = "http://www.w3.org/2000/09/xmldsig#" // NOSONAR
	nsXAdES = "http://uri.etsi.org/01903/v1.3.2#"  // NOSONAR

	algC14N       = "http://www.w3.org/2001/10/xml-exc-c14n#"               // NOSONAR
	algES256      = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"   // NOSONAR
	algSHA256     = "http://www.w3.org/2001/04/xmlenc#sha256"               // NOSONAR
	algEnveloped  = "http://www.w3.org/2000/09/xmldsig#enveloped-signature" // NOSONAR
	typProperties = "http://uri.etsi.org/01903#SignedProperties"            // NOSONAR
	propertiesID  = "xades-signed-properties"
	maxElements   = 200_000
)

// Sign adds the signature to root, and returns the document. The certificate
// goes in KeyInfo and, as its digest, in the signed properties.
func Sign(root *etree.Element, signer crypto.Signer, cert *x509.Certificate, now time.Time) ([]byte, error) {
	document, err := digestOf(root)
	if err != nil {
		return nil, err
	}

	signature := etree.NewElement("ds:Signature")
	signature.CreateAttr("xmlns:ds", nsDS)
	signedInfo := signature.CreateElement("ds:SignedInfo")
	value := signature.CreateElement("ds:SignatureValue")
	signature.CreateElement("ds:KeyInfo").CreateElement("ds:X509Data").CreateElement("ds:X509Certificate").
		SetText(base64.StdEncoding.EncodeToString(cert.Raw))
	properties := qualifyingProperties(signature, cert, now)
	propertiesDigest, err := digestOf(properties)
	if err != nil {
		return nil, err
	}

	algorithm(signedInfo, "ds:CanonicalizationMethod", algC14N)
	algorithm(signedInfo, "ds:SignatureMethod", algES256)
	reference(signedInfo, "", "", document, algEnveloped, algC14N)
	reference(signedInfo, "#"+propertiesID, typProperties, propertiesDigest, algC14N)

	toSign, err := digestOf(signedInfo)
	if err != nil {
		return nil, err
	}
	der, err := signer.Sign(rand.Reader, toSign, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("xades: signing: %w", err)
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil || rs.R.BitLen() > 256 || rs.S.BitLen() > 256 {
		return nil, errors.New("xades: the signature is not of a P-256 key")
	}
	raw := make([]byte, 64)
	rs.R.FillBytes(raw[:32])
	rs.S.FillBytes(raw[32:])
	value.SetText(base64.StdEncoding.EncodeToString(raw))

	root.AddChild(signature)
	doc := etree.NewDocument()
	doc.CreateProcInst("xml", `version="1.0" encoding="UTF-8"`)
	doc.AddChild(root)
	return doc.WriteToBytes()
}

func qualifyingProperties(signature *etree.Element, cert *x509.Certificate, now time.Time) *etree.Element {
	q := signature.CreateElement("ds:Object").CreateElement("xades:QualifyingProperties")
	q.CreateAttr("xmlns:xades", nsXAdES)
	signature.CreateAttr("Id", "signature")
	q.CreateAttr("Target", "#signature")
	signed := q.CreateElement("xades:SignedProperties")
	signed.CreateAttr("Id", propertiesID)
	s := signed.CreateElement("xades:SignedSignatureProperties")
	s.CreateElement("xades:SigningTime").SetText(now.UTC().Format("2006-01-02T15:04:05Z"))
	digest := s.CreateElement("xades:SigningCertificateV2").CreateElement("xades:Cert").CreateElement("xades:CertDigest")
	algorithm(digest, "ds:DigestMethod", algSHA256)
	sum := sha256.Sum256(cert.Raw)
	digest.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(sum[:]))
	format := signed.CreateElement("xades:SignedDataObjectProperties").CreateElement("xades:DataObjectFormat")
	format.CreateAttr("ObjectReference", "#document")
	format.CreateElement("xades:MimeType").SetText("application/xml")
	return signed
}

func algorithm(parent *etree.Element, tag, id string) *etree.Element {
	el := parent.CreateElement(tag)
	el.CreateAttr("Algorithm", id)
	return el
}

func reference(parent *etree.Element, uri, typ string, digest []byte, transforms ...string) {
	ref := parent.CreateElement("ds:Reference")
	if uri == "" {
		ref.CreateAttr("Id", "document")
	}
	if typ != "" {
		ref.CreateAttr("Type", typ)
	}
	ref.CreateAttr("URI", uri)
	list := ref.CreateElement("ds:Transforms")
	for _, t := range transforms {
		algorithm(list, "ds:Transform", t)
	}
	algorithm(ref, "ds:DigestMethod", algSHA256)
	ref.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(digest))
}

// Verify checks that raw is signed by one of signers, and returns the document
// without its signature: exactly what was signed. The certificate that the
// document brings is not used.
//
// It accepts only the shape that Sign writes, and that annex B of TS 119 612
// asks for: one signature, child of the root, over the whole document.
func Verify(raw []byte, signers []*x509.Certificate, now time.Time) (*etree.Element, error) {
	doc := etree.NewDocument()
	doc.ReadSettings.Entity = nil
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, fmt.Errorf("xades: %w", err)
	}
	for _, token := range doc.Child {
		if _, ok := token.(*etree.Directive); ok {
			return nil, errors.New("xades: a document type is not allowed")
		}
	}
	root := doc.Root()
	if root == nil {
		return nil, errors.New("xades: no document")
	}
	signature, err := onlySignature(root)
	if err != nil {
		return nil, err
	}
	signedInfo := signature.SelectElement("SignedInfo")
	value := signature.SelectElement("SignatureValue")
	if signedInfo == nil || value == nil || !hasAlgorithm(signedInfo, "CanonicalizationMethod", algC14N) || !hasAlgorithm(signedInfo, "SignatureMethod", algES256) {
		return nil, errors.New("xades: the signature is not exclusive C14N with ES256")
	}
	// Before anything else is read: SignedInfo is of the signer.
	if err := checkValue(signedInfo, value, signers, now); err != nil {
		return nil, err
	}

	references := signedInfo.SelectElements("Reference")
	if len(references) != 2 {
		return nil, fmt.Errorf("xades: %d references, want the document and the signed properties", len(references))
	}
	properties := signature.FindElement("./Object/QualifyingProperties/SignedProperties")
	if properties == nil {
		return nil, errors.New("xades: no signed properties")
	}
	if err := checkReference(references[1], "#"+properties.SelectAttrValue("Id", ""), properties, algC14N); err != nil {
		return nil, err
	}
	root.RemoveChild(signature)
	if err := checkReference(references[0], "", root, algEnveloped, algC14N); err != nil {
		return nil, err
	}
	return root, nil
}

func onlySignature(root *etree.Element) (*etree.Element, error) {
	var found []*etree.Element
	count := 0
	var walk func(el *etree.Element) bool
	walk = func(el *etree.Element) bool {
		if count++; count > maxElements {
			return false
		}
		for _, child := range el.ChildElements() {
			if child.Tag == "Signature" && child.NamespaceURI() == nsDS {
				found = append(found, child)
			}
			if !walk(child) {
				return false
			}
		}
		return true
	}
	if !walk(root) {
		return nil, errors.New("xades: the document is too large")
	}
	if len(found) != 1 || found[0].Parent() != root {
		return nil, errors.New("xades: the document must have one signature, child of the root")
	}
	return found[0], nil
}

func checkValue(signedInfo, value *etree.Element, signers []*x509.Certificate, now time.Time) error {
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value.Text()), ""))
	if err != nil || len(raw) != 64 {
		return errors.New("xades: the signature value is not of ES256")
	}
	digest, err := digestOf(signedInfo)
	if err != nil {
		return err
	}
	r, s := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	for _, signer := range signers {
		key, ok := signer.PublicKey.(*ecdsa.PublicKey)
		if ok && !now.Before(signer.NotBefore) && !now.After(signer.NotAfter) && ecdsa.Verify(key, digest, r, s) {
			return nil
		}
	}
	return errors.New("xades: the signature is not of a known signer")
}

func checkReference(ref *etree.Element, uri string, el *etree.Element, transforms ...string) error {
	attr := ref.SelectAttr("URI")
	if attr == nil || attr.Value != uri || (uri == "#") {
		return fmt.Errorf("xades: the reference is not %q", uri)
	}
	got := ref.FindElements("./Transforms/Transform")
	if len(got) != len(transforms) || !hasAlgorithm(ref, "DigestMethod", algSHA256) {
		return errors.New("xades: unexpected transforms or digest")
	}
	for i, t := range got {
		if t.SelectAttrValue("Algorithm", "") != transforms[i] || len(t.ChildElements()) > 0 {
			return errors.New("xades: unexpected transform")
		}
	}
	digest, err := digestOf(el)
	if err != nil {
		return err
	}
	value := ref.SelectElement("DigestValue")
	if value == nil || strings.TrimSpace(value.Text()) != base64.StdEncoding.EncodeToString(digest) {
		return errors.New("xades: the document was changed after the signature")
	}
	return nil
}

func hasAlgorithm(parent *etree.Element, tag, id string) bool {
	el := parent.SelectElement(tag)
	return el != nil && el.SelectAttrValue("Algorithm", "") == id
}

func digestOf(el *etree.Element) ([]byte, error) {
	form, err := canonical(el)
	if err != nil {
		return nil, fmt.Errorf("xades: %w", err)
	}
	sum := sha256.Sum256(form)
	return sum[:], nil
}

func canonical(el *etree.Element) ([]byte, error) {
	return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(withNamespaces(el))
}

// withNamespaces is a copy of el that declares the namespaces of its ancestors,
// so that it is canonicalized as in its document.
func withNamespaces(el *etree.Element) *etree.Element {
	out := el.Copy()
	for parent := el.Parent(); parent != nil; parent = parent.Parent() {
		for _, a := range parent.Attr {
			if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
				if out.SelectAttr(a.FullKey()) == nil {
					out.CreateAttr(a.FullKey(), a.Value)
				}
			}
		}
	}
	return out
}
