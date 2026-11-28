package pki

import (
	"crypto/x509"
	"net/url"
	"strings"
)

const (
	serviceURIScheme = "spiffe"
	serviceURIHost   = "local-gateway"
	serviceURIPrefix = "/service/"
)

// ServiceURI returns the single identity carried by certificates issued for
// service. The gateway compares this identity exactly when authorizing an mTLS
// request.
func ServiceURI(service string) *url.URL {
	return &url.URL{
		Scheme: serviceURIScheme,
		Host:   serviceURIHost,
		Path:   serviceURIPrefix + service,
	}
}

// ServiceFromCertificate returns the service identity embedded in cert.
// Certificates without exactly one gateway service URI are rejected.
func ServiceFromCertificate(cert *x509.Certificate) (string, bool) {
	if cert == nil || len(cert.URIs) != 1 {
		return "", false
	}

	uri := cert.URIs[0]
	if uri.Scheme != serviceURIScheme || uri.Host != serviceURIHost ||
		uri.RawQuery != "" || uri.Fragment != "" ||
		!strings.HasPrefix(uri.Path, serviceURIPrefix) {
		return "", false
	}

	service := strings.TrimPrefix(uri.Path, serviceURIPrefix)
	if service == "" || strings.Contains(service, "/") {
		return "", false
	}
	return service, true
}

// CertificateAllowsService reports whether cert is a client certificate
// limited to service.
func CertificateAllowsService(cert *x509.Certificate, service string) bool {
	if cert == nil {
		return false
	}
	allowed := false
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	certService, ok := ServiceFromCertificate(cert)
	return ok && certService == service
}

// PurposeFromCertificate returns the single purpose recorded at issuance.
func PurposeFromCertificate(cert *x509.Certificate) (string, bool) {
	if cert == nil || len(cert.Subject.OrganizationalUnit) != 1 {
		return "", false
	}
	return cert.Subject.OrganizationalUnit[0], true
}
