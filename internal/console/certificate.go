package console

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"
)

var errInvalidCertificate = errors.New("certificate must contain a PEM-encoded X.509 certificate")

func parseCertificatePEM(value string, now time.Time) (Certificate, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" {
		return Certificate{Status: CertificateInvalid}, errInvalidCertificate
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Certificate{Status: CertificateInvalid}, errInvalidCertificate
	}

	notBefore := cert.NotBefore.UTC()
	notAfter := cert.NotAfter.UTC()
	sum := sha256.Sum256(cert.Raw)
	certificate := Certificate{
		PEM:         value,
		Fingerprint: "SHA256:" + hex.EncodeToString(sum[:]),
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		NotBefore:   &notBefore,
		NotAfter:    &notAfter,
	}
	certificate.Status = evaluateCertificate(certificate, now)
	return certificate, nil
}

func evaluateCertificate(cert Certificate, now time.Time) string {
	if cert.Status == CertificateInvalid {
		return CertificateInvalid
	}
	if cert.NotAfter == nil {
		if cert.Status == "" || cert.Status == CertificateMissing {
			return CertificateMissing
		}
		return cert.Status
	}
	if cert.NotBefore != nil && now.Before(*cert.NotBefore) {
		return CertificateNotYetValid
	}
	if !now.Before(*cert.NotAfter) {
		return CertificateExpired
	}
	if cert.NotAfter.Sub(now) <= certificateRenewalWindow {
		return CertificateExpiringSoon
	}
	return CertificateValid
}

func certificateView(cert Certificate, now time.Time) (string, string, string, string, *time.Time) {
	status := evaluateCertificate(cert, now)
	return status, cert.Fingerprint, cert.Subject, cert.Issuer, cloneTime(cert.NotAfter)
}
