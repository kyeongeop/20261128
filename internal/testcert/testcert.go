// Package testcert builds a purely local PKI (root CA + intermediate CA +
// leaf certificates) for gateway fixtures and tests. Nothing here performs
// network access.
package testcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// CA holds the local root and intermediate certificates plus their keys.
type CA struct {
	Root         *x509.Certificate
	Intermediate *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	interKey     *ecdsa.PrivateKey
	serial       *big.Int
}

// NewCA creates a root CA and one intermediate CA valid around now.
func NewCA(now time.Time) (*CA, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Local Fixture Root CA", Organization: []string{"LocalTLS"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate,
		&rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	interTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Local Fixture Intermediate CA", Organization: []string{"LocalTLS"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTemplate, rootCert,
		&interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}

	return &CA{
		Root:         rootCert,
		Intermediate: interCert,
		rootKey:      rootKey,
		interKey:     interKey,
		serial:       big.NewInt(100),
	}, nil
}

// Leaf is a generated leaf certificate with its PEM bundle and key.
type Leaf struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
}

// IssueLeaf signs a leaf certificate for the given DNS names. When
// fullChain is true the bundle contains leaf + intermediate + root,
// otherwise only the leaf PEM is returned (used to emulate a broken chain).
func (ca *CA) IssueLeaf(domains []string, notBefore, notAfter time.Time, fullChain bool) (Leaf, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Leaf{}, err
	}
	ca.serial.Add(ca.serial, big.NewInt(1))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial.Int64()),
		Subject:      pkix.Name{CommonName: domains[0], Organization: []string{"LocalTLS Gateway"}},
		DNSNames:     domains,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Intermediate,
		&leafKey.PublicKey, ca.interKey)
	if err != nil {
		return Leaf{}, err
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return Leaf{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if fullChain {
		certPEM = append(certPEM,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Intermediate.Raw})...)
		certPEM = append(certPEM,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Root.Raw})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return Leaf{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return Leaf{Certificate: leafCert, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

// WritePair writes a certificate bundle and its private key into dir,
// creating the directory when needed.
func WritePair(dir, certName, keyName string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, certName), certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, keyName), keyPEM, 0o600)
}
