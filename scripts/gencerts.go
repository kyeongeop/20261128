// Command gencerts creates self-signed development certificates for
// the gateway. Usage:
//
//	go run ./scripts/gencerts.go -out certs
//
// It writes default.pem/default-key.pem, api.example.com.pem(+key) and
// star.apps.example.com.pem(+key) matching config/routes.json.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func writeCert(dir, name, cn string, dnsNames []string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	certOut, err := os.Create(filepath.Join(dir, name+".pem"))
	if err != nil {
		log.Fatal(err)
	}
	defer certOut.Close()
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		log.Fatal(err)
	}
	keyOut, err := os.Create(filepath.Join(dir, name+"-key.pem"))
	if err != nil {
		log.Fatal(err)
	}
	defer keyOut.Close()
	pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func main() {
	out := flag.String("out", "certs", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	writeCert(*out, "default", "default.local", []string{"default.local"})
	writeCert(*out, "api.example.com", "api.example.com", []string{"api.example.com"})
	writeCert(*out, "star.apps.example.com", "*.apps.example.com", []string{"*.apps.example.com"})
	log.Printf("certificates written to %s", *out)
}
