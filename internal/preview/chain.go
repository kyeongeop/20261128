package preview

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"local/tlsgateway/internal/pki"
)

const previewSalt = "tls-gateway/preview/v1"

type Chain struct {
	Leaf         *x509.Certificate
	Intermediate *x509.Certificate
	Root         *x509.Certificate
	LeafKey      crypto.Signer
	Served       []*x509.Certificate
	ServedPEM    []byte
	RootPEM      []byte
	ChainSHA256  string
}

func BuildChain(seed []byte, source *x509.Certificate) (*Chain, error) {
	if source == nil {
		return nil, fmt.Errorf("preview source certificate is nil")
	}
	rootKey, rootPub, err := derivedKey(seed, "root")
	if err != nil {
		return nil, err
	}
	interKey, interPub, err := derivedKey(seed, "intermediate")
	if err != nil {
		return nil, err
	}
	leafKey, leafPub, err := derivedKey(seed, "leaf")
	if err != nil {
		return nil, err
	}

	notBefore, leafNotAfter := previewValidity(source)
	rootTemplate := caTemplate(seed, "root", rootPub, notBefore, leafNotAfter.Add(5*365*24*time.Hour), 1)
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPub, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create preview root: %w", err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interTemplate := caTemplate(seed, "intermediate", interPub, notBefore, leafNotAfter.Add(365*24*time.Hour), 0)
	interDER, err := x509.CreateCertificate(rand.Reader, interTemplate, root, interPub, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create preview intermediate: %w", err)
	}
	intermediate, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}

	leafTemplate := leafTemplate(seed, source, leafPub, notBefore, leafNotAfter)
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, intermediate, leafPub, interKey)
	if err != nil {
		return nil, fmt.Errorf("create preview leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, err
	}

	served := []*x509.Certificate{leaf, intermediate}
	servedPEM := pki.EncodeCertificates(served)
	sum := sha256.New()
	for _, cert := range served {
		sum.Write(cert.Raw)
	}
	return &Chain{
		Leaf:         leaf,
		Intermediate: intermediate,
		Root:         root,
		LeafKey:      leafKey,
		Served:       served,
		ServedPEM:    servedPEM,
		RootPEM:      pki.EncodeCertificates([]*x509.Certificate{root}),
		ChainSHA256:  "sha256:" + hex.EncodeToString(sum.Sum(nil)),
	}, nil
}

func derivedKey(seed []byte, label string) (crypto.Signer, ed25519.PublicKey, error) {
	material, err := hkdf.Key(sha256.New, seed, []byte(previewSalt), label, ed25519.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(material)
	return key, key.Public().(ed25519.PublicKey), nil
}

func derivedSerial(seed []byte, label string) *big.Int {
	material, err := hkdf.Key(sha256.New, seed, []byte(previewSalt), "serial/"+label, 16)
	if err != nil {
		panic(err)
	}
	serial := new(big.Int).SetBytes(material)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial
}

func subjectKeyID(pub ed25519.PublicKey) []byte {
	sum := sha256.Sum256(pub)
	return append([]byte(nil), sum[:20]...)
}

func previewValidity(source *x509.Certificate) (time.Time, time.Time) {
	lifetime := source.NotAfter.Sub(source.NotBefore)
	if lifetime < 90*24*time.Hour {
		lifetime = 90 * 24 * time.Hour
	}
	notBefore := source.NotBefore.UTC()
	notAfter := source.NotAfter.UTC().Add(lifetime)
	return notBefore, notAfter
}

func caTemplate(seed []byte, label string, pub ed25519.PublicKey, notBefore, notAfter time.Time, pathLen int) *x509.Certificate {
	name := previewName(seed, label)
	template := &x509.Certificate{
		SerialNumber:          derivedSerial(seed, label),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"TLS Gateway Preview"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLen == 0,
		SubjectKeyId:          subjectKeyID(pub),
	}
	return template
}

func leafTemplate(seed []byte, source *x509.Certificate, pub ed25519.PublicKey, notBefore, notAfter time.Time) *x509.Certificate {
	subject := source.Subject
	if subject.CommonName == "" && len(source.DNSNames) > 0 {
		subject.CommonName = source.DNSNames[0]
	}
	template := &x509.Certificate{
		SerialNumber:          derivedSerial(seed, "leaf"),
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), source.DNSNames...),
		IPAddresses:           append([]net.IP(nil), source.IPAddresses...),
		EmailAddresses:        append([]string(nil), source.EmailAddresses...),
		URIs:                  append([]*url.URL(nil), source.URIs...),
		SubjectKeyId:          subjectKeyID(pub),
	}
	return template
}

func previewName(seed []byte, label string) string {
	sum := sha256.Sum256(append(append([]byte(nil), seed...), []byte(label)...))
	return fmt.Sprintf("TLS Gateway Preview %s %s", label, hex.EncodeToString(sum[:4]))
}
