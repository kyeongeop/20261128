package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"local-tls-gateway/internal/enrollclient"
	"local-tls-gateway/internal/pki"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "registration failed:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		gatewayURL = flag.String("gateway", "https://localhost:8443", "gateway base URL")
		token      = flag.String("invite", os.Getenv("GATEWAY_INVITE_TOKEN"), "one-time invitation token")
		caFile     = flag.String("ca", ".gateway-state/ca.crt", "gateway CA certificate")
		outDir     = flag.String("out", ".client-certs", "output directory")
		serverName = flag.String("server-name", "", "optional TLS server name override")
	)
	flag.Parse()

	if *token == "" {
		return errors.New("set -invite or GATEWAY_INVITE_TOKEN")
	}
	if !strings.HasPrefix(*gatewayURL, "https://") {
		return errors.New("gateway URL must use https")
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		return fmt.Errorf("read CA certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("CA file does not contain a certificate")
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: *serverName,
	}
	client, err := enrollclient.New(*gatewayURL, &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	})
	if err != nil {
		return err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate client key: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bundle, err := client.Enroll(ctx, *token, key)
	if err != nil {
		return err
	}
	certificate, err := parseCertificate(bundle.CertificatePEM)
	if err != nil {
		return err
	}
	service, ok := pki.ServiceFromCertificate(certificate)
	if !ok || service != bundle.Service {
		return errors.New("gateway returned a certificate with an unexpected service identity")
	}
	if !pki.CertificateAllowsService(certificate, bundle.Service) {
		return errors.New("gateway returned a certificate that is not valid for the invited service")
	}

	keyPEM, err := pki.PrivateKeyPEM(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"client.crt", bundle.CertificatePEM, 0o644},
		{"client.key", keyPEM, 0o600},
		{"ca.crt", bundle.CAPEM, 0o644},
	}
	for _, file := range files {
		path := filepath.Join(*outDir, file.name)
		if err := writeExclusive(path, file.data, file.mode); err != nil {
			return err
		}
	}
	fmt.Printf("registered service=%s purpose=%s expires=%s\n",
		bundle.Service,
		bundle.Purpose,
		bundle.NotAfter.Format(time.RFC3339),
	)
	return nil
}

func parseCertificate(certificatePEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("gateway response has no certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	return certificate, nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}
