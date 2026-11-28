package preview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/inventory"
)

type Engine struct {
	Config  *config.Config
	Now     func() time.Time
	Persist bool
}

func NewEngine(cfg *config.Config) *Engine {
	return &Engine{
		Config:  cfg,
		Now:     time.Now,
		Persist: true,
	}
}

func (e *Engine) Run(ctx context.Context, certificateID string) (*Result, error) {
	now := e.Now()
	entry, err := inventory.Select(e.Config, certificateID, now)
	if err != nil {
		return nil, err
	}
	rec := entry.Config
	inputDigest, err := InputDigest(e.Config, rec)
	if err != nil {
		return nil, err
	}
	chain, err := BuildChain([]byte(inputDigest), entry.Chain.Leaf)
	if err != nil {
		return nil, err
	}

	result := &Result{
		SchemaVersion: ResultSchemaVersion,
		InputDigest:   inputDigest,
		CertificateID: rec.ID,
		Source: SourceInfo{
			SerialNumber: entry.Chain.Leaf.SerialNumber.Text(16),
			NotBefore:    timeString(entry.Chain.Leaf.NotBefore),
			NotAfter:     timeString(entry.Chain.Leaf.NotAfter),
			SHA256:       rawSHA256(entry.Chain.Leaf.Raw),
			DNSNames:     append([]string(nil), entry.Chain.Leaf.DNSNames...),
			ChainLength:  len(entry.Chain.Certs),
		},
		Candidate: CandidateInfo{
			SerialNumber:      chain.Leaf.SerialNumber.Text(16),
			NotBefore:         timeString(chain.Leaf.NotBefore),
			NotAfter:          timeString(chain.Leaf.NotAfter),
			LeafSPKISHA256:    "sha256:" + spkiPin(chain.Leaf.RawSubjectPublicKeyInfo),
			ChainSHA256:       chain.ChainSHA256,
			PreviewRootSHA256: "sha256:" + rawSHA256(chain.Root.Raw),
			DNSNames:          append([]string(nil), chain.Leaf.DNSNames...),
		},
	}

	clients := affectedClients(e.Config, rec, chain)
	if len(clients) == 0 {
		result.Warnings = append(result.Warnings, "no configured client matches this certificate")
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ID < clients[j].ID })
	for i := range clients {
		clientResult := handshakeClient(ctx, e.Config, rec, chain, clients[i])
		result.AffectedClients = append(result.AffectedClients, clientResult)
		if clientResult.Blocking {
			result.BlockingFailures = append(result.BlockingFailures, clientResult.ClientID)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.Passed = len(result.AffectedClients) > 0 && len(result.BlockingFailures) == 0
	if result.Passed {
		result.Status = "pass"
	} else {
		result.Status = "fail"
	}
	if err := FinalizeResult(result); err != nil {
		return nil, err
	}
	if e.Persist {
		if err := SaveResult(e.Config, result, chain); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func affectedClients(cfg *config.Config, rec *config.Certificate, chain *Chain) []*config.Client {
	var clients []*config.Client
	for i := range cfg.Clients {
		client := &cfg.Clients[i]
		if client.CertificateID != "" {
			if client.CertificateID == rec.ID {
				clients = append(clients, client)
			}
			continue
		}
		if client.ServerName != "" && chain.Leaf.VerifyHostname(client.ServerName) == nil {
			clients = append(clients, client)
		}
	}
	return clients
}

func rawSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (r *Result) Summary() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s: %s (%d clients, %d blocking failures)",
		r.CertificateID, r.Status, len(r.AffectedClients), len(r.BlockingFailures))
}
