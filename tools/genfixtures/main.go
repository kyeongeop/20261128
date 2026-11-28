// Command genfixtures creates the local CA and test certificates.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

type spec struct {
	name      string
	kind      string
	sans      []string
	notBefore time.Time
	notAfter  time.Time
}

func main() {
	out := "testdata/certs"
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	caTemplate := &x509.Certificate{
		SerialNumber:          serial(1),
		Subject:               pkix.Name{CommonName: "Local TLS Test CA", Organization: []string{"Local TLS Gateway"}},
		NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	must(err)
	caCert, err := x509.ParseCertificate(caDER)
	must(err)
	writePEM(filepath.Join(out, "ca.pem"), "CERTIFICATE", caDER)

	validFrom := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	validTo := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	specs := []spec{
		{name: "rsa", kind: "rsa", sans: []string{"rsa.example.test"}, notBefore: validFrom, notAfter: validTo},
		{name: "ecdsa", kind: "ecdsa", sans: []string{"ecdsa.example.test"}, notBefore: validFrom, notAfter: validTo},
		{name: "dual-rsa", kind: "rsa", sans: []string{"dual.example.test"}, notBefore: validFrom, notAfter: validTo},
		{name: "dual-ecdsa", kind: "ecdsa", sans: []string{"dual.example.test"}, notBefore: validFrom, notAfter: validTo},
		{name: "tls13", kind: "ecdsa", sans: []string{"tls13.example.test"}, notBefore: validFrom, notAfter: validTo},
		{name: "expired", kind: "rsa", sans: []string{"expired.example.test"}, notBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), notAfter: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "wronghost", kind: "rsa", sans: []string{"wronghost-alt.example.test"}, notBefore: validFrom, notAfter: validTo},
	}
	for i, s := range specs {
		var privateKey any
		var publicKey any
		if s.kind == "rsa" {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			must(err)
			privateKey, publicKey = key, &key.PublicKey
		} else {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			must(err)
			privateKey, publicKey = key, &key.PublicKey
		}
		template := &x509.Certificate{
			SerialNumber:          serial(int64(i + 2)),
			Subject:               pkix.Name{CommonName: s.sans[0], Organization: []string{"Local TLS Gateway"}},
			DNSNames:              s.sans,
			NotBefore:             s.notBefore,
			NotAfter:              s.notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, publicKey, caKey)
		must(err)
		writePEM(filepath.Join(out, s.name+".crt"), "CERTIFICATE", der)
		keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
		must(err)
		writePEM(filepath.Join(out, s.name+".key"), "PRIVATE KEY", keyDER)
	}
}

func serial(n int64) *big.Int { return big.NewInt(n) }

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func writePEM(path, blockType string, der []byte) {
	must(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o644))
}
