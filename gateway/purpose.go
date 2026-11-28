package gateway

import (
	"crypto/x509"
	"encoding/json"
)

// Purpose identifies the intended use a revocation applies to. It maps onto
// the extended key usages carried by a client certificate so that a
// certificate revoked for one purpose may keep serving another.
type Purpose string

const (
	// PurposeAny revokes the certificate for every purpose.
	PurposeAny Purpose = "any"
	// PurposeClientAuth maps to x509.ExtKeyUsageClientAuth.
	PurposeClientAuth Purpose = "clientAuth"
	// PurposeServerAuth maps to x509.ExtKeyUsageServerAuth.
	PurposeServerAuth Purpose = "serverAuth"
	// PurposeCodeSigning maps to x509.ExtKeyUsageCodeSigning.
	PurposeCodeSigning Purpose = "codeSigning"
	// PurposeEmailProtection maps to x509.ExtKeyUsageEmailProtection.
	PurposeEmailProtection Purpose = "emailProtection"
)

// ekuByPurpose is the lookup used by the gateway when a TLS connection
// presents a certificate.
var ekuByPurpose = map[Purpose]x509.ExtKeyUsage{
	PurposeAny:             x509.ExtKeyUsageAny,
	PurposeClientAuth:      x509.ExtKeyUsageClientAuth,
	PurposeServerAuth:      x509.ExtKeyUsageServerAuth,
	PurposeCodeSigning:     x509.ExtKeyUsageCodeSigning,
	PurposeEmailProtection: x509.ExtKeyUsageEmailProtection,
}

// purposeByEKU is the reverse of ekuByPurpose and is used when deriving the
// purpose directly from a certificate.
var purposeByEKU = map[x509.ExtKeyUsage]Purpose{
	x509.ExtKeyUsageAny:             PurposeAny,
	x509.ExtKeyUsageClientAuth:      PurposeClientAuth,
	x509.ExtKeyUsageServerAuth:      PurposeServerAuth,
	x509.ExtKeyUsageCodeSigning:     PurposeCodeSigning,
	x509.ExtKeyUsageEmailProtection: PurposeEmailProtection,
}

// MarshalJSON emits the wire name (e.g. "clientAuth") instead of the raw
// enum number so notifications stay readable by backends in any language.
func (p Purpose) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(p))
}

// UnmarshalJSON accepts the wire name and rejects unknown purposes.
func (p *Purpose) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	parsed := Purpose(name)
	if _, ok := ekuByPurpose[parsed]; !ok {
		return ErrUnknownPurpose
	}
	*p = parsed
	return nil
}

// purposeForEKU translates a certificate EKU into the matching purpose.
// ExtKeyUsageAny and unmapped usages resolve to PurposeAny so that an
// any-purpose revocation always catches them.
func purposeForEKU(eku x509.ExtKeyUsage) Purpose {
	if p, ok := purposeByEKU[eku]; ok {
		return p
	}
	return PurposeAny
}
