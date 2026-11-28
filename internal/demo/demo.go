package demo

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/pki"
)

type authority struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func Init(dir string, force bool) error {
	if err := prepareDir(dir, force); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	root, err := makeCA("TLS Gateway Demo Root", now.Add(-365*24*time.Hour), now.Add(10*365*24*time.Hour), 1, nil, nil)
	if err != nil {
		return err
	}
	intermediate, err := makeCA("TLS Gateway Demo Intermediate", now.Add(-180*24*time.Hour), now.Add(5*365*24*time.Hour), 0, root.cert, root.key)
	if err != nil {
		return err
	}
	apiLeaf, apiKey, err := makeLeaf("api.local", []string{"api.local"}, now.Add(-30*24*time.Hour), now.Add(48*time.Hour), intermediate)
	if err != nil {
		return err
	}
	adminLeaf, adminKey, err := makeLeaf("admin.local", []string{"admin.local"}, now.Add(-24*time.Hour), now.Add(180*24*time.Hour), intermediate)
	if err != nil {
		return err
	}

	files := []pki.File{
		{Path: filepath.Join(dir, "pki", "root.pem"), Data: pem.EncodeToMemory(certBlock(root.cert)), Mode: 0o644},
		{Path: filepath.Join(dir, "pki", "root-key.pem"), Data: pem.EncodeToMemory(keyBlock(root.key)), Mode: 0o600},
		{Path: filepath.Join(dir, "pki", "intermediate.pem"), Data: intermediate.pem, Mode: 0o644},
		{Path: filepath.Join(dir, "pki", "intermediate-key.pem"), Data: pem.EncodeToMemory(keyBlock(intermediate.key)), Mode: 0o600},
		{Path: filepath.Join(dir, "pki", "api", "cert.pem"), Data: pki.EncodeCertificates([]*x509.Certificate{apiLeaf, intermediate.cert}), Mode: 0o644},
		{Path: filepath.Join(dir, "pki", "api", "key.pem"), Data: pem.EncodeToMemory(keyBlock(apiKey)), Mode: 0o600},
		{Path: filepath.Join(dir, "pki", "admin", "cert.pem"), Data: pki.EncodeCertificates([]*x509.Certificate{adminLeaf, intermediate.cert}), Mode: 0o644},
		{Path: filepath.Join(dir, "pki", "admin", "key.pem"), Data: pem.EncodeToMemory(keyBlock(adminKey)), Mode: 0o600},
	}
	if err := pki.ReplaceFiles(files...); err != nil {
		return err
	}

	apiPin := "sha256:" + hex.EncodeToString(spkiSHA256(apiLeaf))
	cfg := config.Config{
		Listen:           "127.0.0.1:8443",
		AdminListen:      "127.0.0.1:8080",
		StateDir:         ".tls-gateway",
		PreviewSeed:      "tls-gateway-demo-preview-v1",
		HandshakeTimeout: "5s",
		Certificates: []config.Certificate{
			{
				ID:          "api",
				CertFile:    "pki/api/cert.pem",
				KeyFile:     "pki/api/key.pem",
				RenewBefore: "168h",
				Validity:    "2160h",
				ALPN:        []string{"h2", "http/1.1"},
				Issuer: &config.Issuer{
					CertFile:  "pki/intermediate.pem",
					KeyFile:   "pki/intermediate-key.pem",
					ChainFile: "pki/root.pem",
				},
			},
			{
				ID:          "admin",
				CertFile:    "pki/admin/cert.pem",
				KeyFile:     "pki/admin/key.pem",
				RenewBefore: "168h",
				Validity:    "2160h",
				ALPN:        []string{"http/1.1"},
				Issuer: &config.Issuer{
					CertFile:  "pki/intermediate.pem",
					KeyFile:   "pki/intermediate-key.pem",
					ChainFile: "pki/root.pem",
				},
			},
		},
		Clients: []config.Client{
			{
				ID:            "web-console",
				ServerName:    "api.local",
				RootFiles:     []string{"pki/root.pem"},
				MinTLSVersion: "1.2",
				MaxTLSVersion: "1.3",
				ALPN:          []string{"h2"},
				TrustPreview:  true,
			},
			{
				ID:            "mobile-app",
				ServerName:    "api.local",
				RootFiles:     []string{"pki/root.pem"},
				MinTLSVersion: "1.3",
				MaxTLSVersion: "1.3",
				ALPN:          []string{"h2"},
				TrustPreview:  true,
			},
			{
				ID:            "legacy-scanner",
				ServerName:    "api.local",
				RootFiles:     []string{"pki/root.pem"},
				MinTLSVersion: "1.0",
				MaxTLSVersion: "1.1",
				TrustPreview:  true,
				Optional:      true,
			},
			{
				ID:            "pinned-robot",
				ServerName:    "api.local",
				RootFiles:     []string{"pki/root.pem"},
				MinTLSVersion: "1.2",
				ALPN:          []string{"http/1.1"},
				PinnedSPKI:    []string{apiPin},
				TrustPreview:  true,
				Optional:      true,
			},
			{
				ID:            "admin-cli",
				ServerName:    "admin.local",
				RootFiles:     []string{"pki/root.pem"},
				MinTLSVersion: "1.2",
				ALPN:          []string{"http/1.1"},
				TrustPreview:  true,
			},
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := pki.WriteAtomic(filepath.Join(dir, "config.json"), raw, 0o644); err != nil {
		return err
	}
	return nil
}

func prepareDir(dir string, force bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return os.MkdirAll(dir, 0o755)
		}
		return err
	}
	if len(entries) > 0 && !force {
		return fmt.Errorf("directory %s is not empty (use --force to overwrite)", dir)
	}
	return nil
}

func makeCA(cn string, notBefore, notAfter time.Time, pathLen int, parent *x509.Certificate, parentKey ed25519.PrivateKey) (*authority, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"TLS Gateway Demo"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLen == 0,
	}
	parentCert, signer := template, key
	if parent != nil {
		parentCert, signer = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parentCert, pub, signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, pem: pem.EncodeToMemory(certBlock(cert))}, nil
}

func makeLeaf(cn string, dnsNames []string, notBefore, notAfter time.Time, issuer *authority) (*x509.Certificate, ed25519.PrivateKey, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"TLS Gateway Demo"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, pub, issuer.key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func spkiSHA256(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return sum[:]
}

func certBlock(cert *x509.Certificate) *pem.Block {
	return &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}
}

func keyBlock(key ed25519.PrivateKey) *pem.Block {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
}
