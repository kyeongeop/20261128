package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

// ClientProfile describes a built-in TLS client used to verify the matrix.
type ClientProfile struct {
	Name               string
	Description        string
	MinVersion         uint16
	MaxVersion         uint16
	CipherSuites       []uint16
	CertificateTypes   []CertificateType
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
}

// Capabilities converts a profile to the matrix's client capability model.
func (p ClientProfile) Capabilities() ClientCapabilities {
	return ClientCapabilities{
		MinVersion:       p.MinVersion,
		MaxVersion:       p.MaxVersion,
		CipherSuites:     append([]uint16(nil), p.CipherSuites...),
		CertificateTypes: append([]CertificateType(nil), p.CertificateTypes...),
	}
}

// TLSConfig builds a crypto/tls client configuration for one SNI.
func (p ClientProfile) TLSConfig(serverName string) *tls.Config {
	config := &tls.Config{
		ServerName:         serverName,
		MinVersion:         p.MinVersion,
		MaxVersion:         p.MaxVersion,
		CipherSuites:       append([]uint16(nil), p.CipherSuites...),
		RootCAs:            p.RootCAs,
		InsecureSkipVerify: p.InsecureSkipVerify,
	}
	if config.MinVersion == 0 {
		config.MinVersion = DefaultMinVersion
	}
	if config.MaxVersion == 0 {
		config.MaxVersion = DefaultMaxVersion
	}
	if len(p.CertificateTypes) > 0 {
		allowed := toTypeSet(p.CertificateTypes)
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return NewCompatibilityError(
					OutcomePolicyRejected, "server did not present a certificate", nil)
			}
			certType, err := CertificateTypeForPublicKey(state.PeerCertificates[0].PublicKey)
			if err != nil || !allowed[certType] {
				return NewCompatibilityError(
					OutcomePolicyRejected,
					fmt.Sprintf("client does not accept certificate type %q (accepts %v)",
						certType, p.CertificateTypes), err)
			}
			return nil
		}
	}
	return config
}

// LoadClientRoots parses local CA PEM data into a root pool.
func LoadClientRoots(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no CA certificates found in PEM data")
	}
	return pool, nil
}
