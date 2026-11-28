package certstore

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// parseCertificates decodes every CERTIFICATE PEM block and returns the
// certificates in file order (leaf first, intermediates, root last).
func parseCertificates(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	remaining := pemBytes
	for {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("解析证书失败: " + err.Error())
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("文件中没有 PEM 编码的 CERTIFICATE 块")
	}
	return certs, nil
}

// IssuerName renders a human-readable issuer, preferring the organization
// and common name fields.
func IssuerName(cert *x509.Certificate) string {
	org := ""
	if len(cert.Issuer.Organization) > 0 {
		org = cert.Issuer.Organization[0]
	}
	switch {
	case org != "" && cert.Issuer.CommonName != "":
		return org + " " + cert.Issuer.CommonName
	case cert.Issuer.CommonName != "":
		return cert.Issuer.CommonName
	default:
		return cert.Issuer.String()
	}
}
