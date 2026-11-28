package preview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"local/tlsgateway/internal/config"
)

type digestDocument struct {
	Version     int            `json:"version"`
	PreviewSeed string         `json:"preview_seed"`
	Certificate digestCert     `json:"certificate"`
	Clients     []digestClient `json:"clients"`
	Files       digestFiles    `json:"files"`
}

type digestCert struct {
	ID          string   `json:"id"`
	RenewBefore string   `json:"renew_before"`
	Validity    string   `json:"validity"`
	ALPN        []string `json:"alpn"`
	HasIssuer   bool     `json:"has_issuer"`
}

type digestClient struct {
	ID            string   `json:"id"`
	ServerName    string   `json:"server_name"`
	CertificateID string   `json:"certificate_id"`
	MinTLSVersion string   `json:"min_tls_version"`
	MaxTLSVersion string   `json:"max_tls_version"`
	ALPN          []string `json:"alpn"`
	PinnedSPKI    []string `json:"pinned_spki_sha256"`
	TrustPreview  bool     `json:"trust_preview_ca"`
	Optional      bool     `json:"optional"`
	RootFiles     [][]byte `json:"root_files"`
}

type digestFiles struct {
	Certificate []byte `json:"certificate"`
	Key         []byte `json:"key"`
	IssuerCert  []byte `json:"issuer_cert,omitempty"`
	IssuerKey   []byte `json:"issuer_key,omitempty"`
	IssuerChain []byte `json:"issuer_chain,omitempty"`
}

func InputDigest(cfg *config.Config, rec *config.Certificate) (string, error) {
	doc := digestDocument{
		Version:     1,
		PreviewSeed: cfg.PreviewSeed,
		Certificate: digestCert{
			ID:          rec.ID,
			RenewBefore: rec.RenewBefore,
			Validity:    rec.Validity,
			ALPN:        append([]string(nil), rec.ALPN...),
			HasIssuer:   rec.Issuer != nil,
		},
	}
	for i := range cfg.Clients {
		client := &cfg.Clients[i]
		dc := digestClient{
			ID:            client.ID,
			ServerName:    client.ServerName,
			CertificateID: client.CertificateID,
			MinTLSVersion: client.MinTLSVersion,
			MaxTLSVersion: client.MaxTLSVersion,
			ALPN:          append([]string(nil), client.ALPN...),
			PinnedSPKI:    append([]string(nil), client.PinnedSPKI...),
			TrustPreview:  client.TrustPreview,
			Optional:      client.Optional,
		}
		for _, rootPath := range client.RootPaths(cfg) {
			raw, err := os.ReadFile(rootPath)
			if err != nil {
				return "", fmt.Errorf("read client %q root %s: %w", client.ID, rootPath, err)
			}
			dc.RootFiles = append(dc.RootFiles, raw)
		}
		doc.Clients = append(doc.Clients, dc)
	}

	var err error
	doc.Files.Certificate, err = os.ReadFile(cfg.Resolve(rec.CertFile))
	if err != nil {
		return "", fmt.Errorf("read certificate %s: %w", rec.CertFile, err)
	}
	doc.Files.Key, err = os.ReadFile(cfg.Resolve(rec.KeyFile))
	if err != nil {
		return "", fmt.Errorf("read key %s: %w", rec.KeyFile, err)
	}
	if rec.Issuer != nil {
		doc.Files.IssuerCert, err = os.ReadFile(cfg.Resolve(rec.Issuer.CertFile))
		if err != nil {
			return "", fmt.Errorf("read issuer certificate %s: %w", rec.Issuer.CertFile, err)
		}
		doc.Files.IssuerKey, err = os.ReadFile(cfg.Resolve(rec.Issuer.KeyFile))
		if err != nil {
			return "", fmt.Errorf("read issuer key %s: %w", rec.Issuer.KeyFile, err)
		}
		if rec.Issuer.ChainFile != "" {
			doc.Files.IssuerChain, err = os.ReadFile(cfg.Resolve(rec.Issuer.ChainFile))
			if err != nil {
				return "", fmt.Errorf("read issuer chain %s: %w", rec.Issuer.ChainFile, err)
			}
		}
	}

	encoded, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
