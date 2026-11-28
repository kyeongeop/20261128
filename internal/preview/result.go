package preview

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/pki"
)

const ResultSchemaVersion = 1

type Result struct {
	SchemaVersion    int            `json:"schema_version"`
	ResultID         string         `json:"result_id"`
	InputDigest      string         `json:"input_digest"`
	CertificateID    string         `json:"certificate_id"`
	Status           string         `json:"status"`
	Passed           bool           `json:"passed"`
	Source           SourceInfo     `json:"source"`
	Candidate        CandidateInfo  `json:"candidate"`
	AffectedClients  []ClientResult `json:"affected_clients"`
	BlockingFailures []string       `json:"blocking_failures,omitempty"`
	Warnings         []string       `json:"warnings,omitempty"`
}

type SourceInfo struct {
	SerialNumber string   `json:"serial_number"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	SHA256       string   `json:"sha256"`
	DNSNames     []string `json:"dns_names"`
	ChainLength  int      `json:"chain_length"`
}

type CandidateInfo struct {
	SerialNumber      string   `json:"serial_number"`
	NotBefore         string   `json:"not_before"`
	NotAfter          string   `json:"not_after"`
	LeafSPKISHA256    string   `json:"leaf_spki_sha256"`
	ChainSHA256       string   `json:"chain_sha256"`
	PreviewRootSHA256 string   `json:"preview_root_sha256"`
	DNSNames          []string `json:"dns_names"`
}

type ClientResult struct {
	ClientID   string `json:"client_id"`
	ServerName string `json:"server_name"`
	Required   bool   `json:"required"`
	Status     string `json:"status"`
	Blocking   bool   `json:"blocking"`
	TLSVersion string `json:"tls_version,omitempty"`
	ALPN       string `json:"alpn,omitempty"`
	PinStatus  string `json:"pin_status"`
	Reason     string `json:"reason,omitempty"`
}

func FinalizeResult(result *Result) error {
	result.ResultID = ""
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	result.ResultID = "sha256:" + hex.EncodeToString(sum[:])
	return nil
}

func VerifyResultID(result *Result) error {
	expected := result.ResultID
	copy := *result
	copy.ResultID = ""
	encoded, err := json.Marshal(&copy)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encoded)
	actual := "sha256:" + hex.EncodeToString(sum[:])
	if expected != actual {
		return fmt.Errorf("preview result id mismatch: stored %s, computed %s", expected, actual)
	}
	return nil
}

func ResultPath(cfg *config.Config, certificateID string) string {
	return filepath.Join(cfg.StateDirPath(), "previews", certificateID+".json")
}

func ChainPath(cfg *config.Config, certificateID string) string {
	return filepath.Join(cfg.StateDirPath(), "previews", certificateID+".chain.pem")
}

func RootPath(cfg *config.Config, certificateID string) string {
	return filepath.Join(cfg.StateDirPath(), "previews", certificateID+".root.pem")
}

func SaveResult(cfg *config.Config, result *Result, chain *Chain) error {
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := pki.WriteAtomic(ResultPath(cfg, result.CertificateID), encoded, 0o644); err != nil {
		return err
	}
	if err := pki.WriteAtomic(ChainPath(cfg, result.CertificateID), chain.ServedPEM, 0o644); err != nil {
		return err
	}
	if err := pki.WriteAtomic(RootPath(cfg, result.CertificateID), chain.RootPEM, 0o644); err != nil {
		return err
	}
	return nil
}

func LoadResult(cfg *config.Config, certificateID string) (*Result, error) {
	raw, err := os.ReadFile(ResultPath(cfg, certificateID))
	if err != nil {
		return nil, fmt.Errorf("load preview result for %q: %w", certificateID, err)
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("decode preview result for %q: %w", certificateID, err)
	}
	if err := VerifyResultID(&result); err != nil {
		return nil, err
	}
	return &result, nil
}

func timeString(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
