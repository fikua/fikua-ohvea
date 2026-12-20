package mdocverify

import (
	"crypto/x509"
	"fmt"
	"time"
)

// validateCertChain checks an X.509 chain (leaf first) taken from an mdoc
// COSE x5chain: every certificate is inside its validity window, each is
// signed by the next, and every non-leaf asserts the CA basic constraint.
// It proves that the presentation is consistent, not that the issuer is
// trusted: that is the checkIssuer argument of Verify.
func validateCertChain(chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return fmt.Errorf("empty certificate chain")
	}

	now := time.Now()
	for _, cert := range chain {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("certificate not valid (expired or not yet valid): %s", cert.Subject)
		}
	}

	for i := 0; i < len(chain)-1; i++ {
		subject, issuer := chain[i], chain[i+1]
		if err := requireCA(issuer); err != nil {
			return err
		}
		if err := verifySignedBy(subject, issuer); err != nil {
			return err
		}
	}

	return nil
}

func requireCA(cert *x509.Certificate) error {
	if !cert.IsCA {
		return fmt.Errorf("issuer certificate is not a CA: %s", cert.Subject)
	}
	return nil
}

func verifySignedBy(subject, issuer *x509.Certificate) error {
	if err := subject.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("certificate %s is not signed by %s: %w", subject.Subject, issuer.Subject, err)
	}
	return nil
}
