package gateway

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"strings"
)

// CertificateType is the public-key family of a server certificate.
type CertificateType string

const (
	CertificateRSA     CertificateType = "rsa"
	CertificateECDSA   CertificateType = "ecdsa"
	CertificateEd25519 CertificateType = "ed25519"
)

// ParseVersion accepts the spellings used by crypto/tls and common TLS tools,
// for example "TLS1.2", "TLS 1.2", "tls1_2", or "1.2".
func ParseVersion(value string) (uint16, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	normalized = strings.ReplaceAll(normalized, " ", "")
	normalized = strings.ReplaceAll(normalized, "_", ".")
	normalized = strings.TrimPrefix(normalized, "tls")
	normalized = strings.TrimPrefix(normalized, "v")

	switch normalized {
	case "1", "1.0":
		return tls.VersionTLS10, nil
	case "1.1":
		return tls.VersionTLS11, nil
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unknown TLS version %q", value)
	}
}

// VersionName returns a compact stable name such as "TLS1.2".
func VersionName(version uint16) string {
	name := tls.VersionName(version)
	if name == "" {
		return fmt.Sprintf("0x%04x", version)
	}
	return strings.ReplaceAll(name, " ", "")
}

// ParseCertificateType accepts lower/upper-case RSA, ECDSA, and Ed25519 names.
func ParseCertificateType(value string) (CertificateType, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "rsa", "rsa2048", "rsa-pss", "rsa_pss":
		return CertificateRSA, nil
	case "ecdsa", "ec", "p256", "p384", "p521":
		return CertificateECDSA, nil
	case "ed25519", "eddsa":
		return CertificateEd25519, nil
	default:
		return "", fmt.Errorf("unknown certificate type %q", value)
	}
}

// CertificateTypeForPublicKey maps a certificate public key to its TLS
// certificate family.
func CertificateTypeForPublicKey(publicKey any) (CertificateType, error) {
	switch publicKey.(type) {
	case *rsa.PublicKey:
		return CertificateRSA, nil
	case *ecdsa.PublicKey:
		return CertificateECDSA, nil
	case ed25519.PublicKey:
		return CertificateEd25519, nil
	default:
		return "", fmt.Errorf("unsupported certificate public key %T", publicKey)
	}
}

// ParseCipherSuites converts IANA/crypto/tls cipher-suite names to IDs.
func ParseCipherSuites(names []string) ([]uint16, error) {
	parsed := make([]uint16, 0, len(names))
	for _, name := range names {
		id, err := ParseCipherSuite(name)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, id)
	}
	return parsed, nil
}

// ParseCipherSuite converts one cipher-suite name to its TLS registry ID.
// Names are matched without regard to case and tolerate an optional "TLS_"
// prefix differences between Go and IANA spellings.
func ParseCipherSuite(name string) (uint16, error) {
	want := normalizeCipherSuiteName(name)
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		got := normalizeCipherSuiteName(tls.CipherSuiteName(suite.ID))
		if got == want {
			return suite.ID, nil
		}
	}
	return 0, fmt.Errorf("unknown cipher suite %q", name)
}

func normalizeCipherSuiteName(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.TrimPrefix(name, "TLS_")
	return name
}

// CipherSuiteName is a package-local alias that always returns a useful name.
func CipherSuiteName(id uint16) string {
	name := tls.CipherSuiteName(id)
	if name == "" {
		return fmt.Sprintf("0x%04x", id)
	}
	return name
}
