package gateway

import (
	"fmt"
	"os"
	"path/filepath"
)

// LocalFixtures groups the checked-in policy, certificate store, and CA.
type LocalFixtures struct {
	Matrix       *Matrix
	Certificates *CertificateStore
	CAPEM        []byte
}

// LoadLocalFixtures loads the standard testdata layout:
// policy.json, certificates.json, and certs/ca.pem.
func LoadLocalFixtures(directory string) (*LocalFixtures, error) {
	matrix, err := LoadMatrixFile(filepath.Join(directory, "policy.json"))
	if err != nil {
		return nil, err
	}
	certificates, err := LoadCertificateStore(filepath.Join(directory, "certificates.json"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(directory, "certs", "ca.pem"))
	if err != nil {
		return nil, fmt.Errorf("read local CA: %w", err)
	}
	return &LocalFixtures{
		Matrix:       matrix,
		Certificates: certificates,
		CAPEM:        caPEM,
	}, nil
}
