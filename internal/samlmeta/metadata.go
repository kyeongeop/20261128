package samlmeta

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Endpoint is one SAML binding/location pair advertised by an identity provider.
type Endpoint struct {
	Binding  string `json:"binding"`
	Location string `json:"location"`
}

// SigningCertificate is the trust material extracted from a metadata file.
type SigningCertificate struct {
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	DERBase64         string    `json:"-"`
}

// Metadata is the identity-provider metadata needed by the console.
type Metadata struct {
	EntityID      string               `json:"entity_id"`
	ValidUntil    *time.Time           `json:"valid_until,omitempty"`
	CacheDuration string               `json:"cache_duration,omitempty"`
	SigningCerts  []SigningCertificate `json:"signing_certificates"`
	SingleSignOn  []Endpoint           `json:"single_sign_on"`
	SingleLogout  []Endpoint           `json:"single_logout"`
}

type metadataEnvelope struct {
	XMLName       xml.Name
	EntityID      string                `xml:"entityID,attr"`
	ValidUntil    string                `xml:"validUntil,attr"`
	CacheDuration string                `xml:"cacheDuration,attr"`
	IDP           *rawIDPDescriptor     `xml:"IDPSSODescriptor"`
	Entities      []rawEntityDescriptor `xml:"EntityDescriptor"`
}

type rawEntityDescriptor struct {
	EntityID      string            `xml:"entityID,attr"`
	ValidUntil    string            `xml:"validUntil,attr"`
	CacheDuration string            `xml:"cacheDuration,attr"`
	IDP           *rawIDPDescriptor `xml:"IDPSSODescriptor"`
}

type rawIDPDescriptor struct {
	KeyDescriptors []rawKeyDescriptor `xml:"KeyDescriptor"`
	SingleSignOn   []rawEndpoint      `xml:"SingleSignOnService"`
	SingleLogout   []rawEndpoint      `xml:"SingleLogoutService"`
}

type rawKeyDescriptor struct {
	Use          string   `xml:"use,attr"`
	Certificates []string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type rawEndpoint struct {
	Binding  string `xml:"Binding,attr"`
	Location string `xml:"Location,attr"`
}

// Parse accepts a SAML EntityDescriptor or EntitiesDescriptor and returns the
// first identity provider it contains.
func Parse(data []byte) (*Metadata, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("SAML metadata is empty")
	}

	var envelope metadataEnvelope
	decoder := xml.NewDecoder(bytes.NewReader(data))
	decoder.Strict = true
	if err := decoder.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("parse SAML metadata XML: %w", err)
	}

	entity, err := selectEntity(envelope)
	if err != nil {
		return nil, err
	}
	metadata, err := buildMetadata(entity)
	if err != nil {
		return nil, err
	}
	return metadata, nil
}

func selectEntity(envelope metadataEnvelope) (rawEntityDescriptor, error) {
	if envelope.IDP != nil {
		return rawEntityDescriptor{
			EntityID:      envelope.EntityID,
			ValidUntil:    envelope.ValidUntil,
			CacheDuration: envelope.CacheDuration,
			IDP:           envelope.IDP,
		}, nil
	}

	for _, entity := range envelope.Entities {
		if entity.IDP != nil {
			return entity, nil
		}
	}
	return rawEntityDescriptor{}, errors.New("metadata does not contain an IDPSSODescriptor")
}

func buildMetadata(entity rawEntityDescriptor) (*Metadata, error) {
	entityID := strings.TrimSpace(entity.EntityID)
	if entityID == "" {
		return nil, errors.New("SAML entityID is required")
	}

	metadata := &Metadata{
		EntityID:      entityID,
		CacheDuration: strings.TrimSpace(entity.CacheDuration),
	}
	if strings.TrimSpace(entity.ValidUntil) != "" {
		validUntil, err := time.Parse(time.RFC3339, strings.TrimSpace(entity.ValidUntil))
		if err != nil {
			return nil, fmt.Errorf("invalid metadata validUntil: %w", err)
		}
		utc := validUntil.UTC()
		metadata.ValidUntil = &utc
	}

	certs, err := parseSigningCertificates(entity.IDP.KeyDescriptors)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("metadata contains no signing certificate")
	}
	metadata.SigningCerts = certs

	metadata.SingleSignOn = parseEndpoints(entity.IDP.SingleSignOn)
	if len(metadata.SingleSignOn) == 0 {
		return nil, errors.New("metadata contains no SingleSignOnService endpoint")
	}
	metadata.SingleLogout = parseEndpoints(entity.IDP.SingleLogout)
	return metadata, nil
}

func parseSigningCertificates(descriptors []rawKeyDescriptor) ([]SigningCertificate, error) {
	seen := make(map[string]struct{})
	var certs []SigningCertificate
	for _, descriptor := range descriptors {
		use := strings.ToLower(strings.TrimSpace(descriptor.Use))
		if use != "" && use != "signing" {
			continue
		}
		for _, encoded := range descriptor.Certificates {
			cert, err := parseCertificate(encoded)
			if err != nil {
				return nil, err
			}
			if _, ok := seen[cert.FingerprintSHA256]; ok {
				continue
			}
			seen[cert.FingerprintSHA256] = struct{}{}
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

func parseCertificate(encoded string) (SigningCertificate, error) {
	der, err := decodeCertificate(encoded)
	if err != nil {
		return SigningCertificate{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return SigningCertificate{}, fmt.Errorf("parse X.509 signing certificate: %w", err)
	}

	sum := sha256.Sum256(cert.Raw)
	return SigningCertificate{
		FingerprintSHA256: hex.EncodeToString(sum[:]),
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		DERBase64:         base64.StdEncoding.EncodeToString(cert.Raw),
	}, nil
}

func decodeCertificate(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid PEM X.509 signing certificate")
		}
		return block.Bytes, nil
	}

	compact := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, trimmed)
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decode X.509 signing certificate: %w", err)
	}
	return der, nil
}

func parseEndpoints(raw []rawEndpoint) []Endpoint {
	seen := make(map[string]struct{})
	var endpoints []Endpoint
	for _, item := range raw {
		binding := strings.TrimSpace(item.Binding)
		location := strings.TrimSpace(item.Location)
		if location == "" {
			continue
		}
		key := binding + "\x00" + location
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		endpoints = append(endpoints, Endpoint{Binding: binding, Location: location})
	}
	return endpoints
}
