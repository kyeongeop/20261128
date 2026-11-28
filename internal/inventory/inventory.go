package inventory

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/pki"
)

var ErrNoRenewalDue = errors.New("no certificate is currently due for renewal")

type Entry struct {
	Config *config.Certificate
	Chain  *pki.Chain
}

type Status struct {
	ID          string    `json:"id"`
	CertFile    string    `json:"cert_file"`
	Serial      string    `json:"serial_number"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	RenewAfter  time.Time `json:"renew_after"`
	Due         bool      `json:"due"`
	DNSNames    []string  `json:"dns_names"`
	ChainLength int       `json:"chain_length"`
	Error       string    `json:"error,omitempty"`
}

func LoadEntry(cfg *config.Config, rec *config.Certificate) (*Entry, error) {
	chain, err := pki.LoadChain(cfg.Resolve(rec.CertFile))
	if err != nil {
		return nil, err
	}
	return &Entry{Config: rec, Chain: chain}, nil
}

func All(cfg *config.Config) []*Entry {
	entries := make([]*Entry, 0, len(cfg.Certificates))
	for i := range cfg.Certificates {
		rec := &cfg.Certificates[i]
		entry, err := LoadEntry(cfg, rec)
		if err != nil {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func NextRenewal(cfg *config.Config, now time.Time) (*Entry, error) {
	type candidate struct {
		entry      *Entry
		renewAfter time.Time
	}
	var due []candidate
	for i := range cfg.Certificates {
		rec := &cfg.Certificates[i]
		entry, err := LoadEntry(cfg, rec)
		if err != nil {
			return nil, fmt.Errorf("load certificate %q: %w", rec.ID, err)
		}
		renewAfter := entry.Chain.Leaf.NotAfter.Add(-rec.RenewBeforeDuration())
		if !now.Before(renewAfter) {
			due = append(due, candidate{entry: entry, renewAfter: renewAfter})
		}
	}
	if len(due) == 0 {
		return nil, ErrNoRenewalDue
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].entry.Chain.Leaf.NotAfter.Equal(due[j].entry.Chain.Leaf.NotAfter) {
			return due[i].entry.Config.ID < due[j].entry.Config.ID
		}
		return due[i].entry.Chain.Leaf.NotAfter.Before(due[j].entry.Chain.Leaf.NotAfter)
	})
	return due[0].entry, nil
}

func Select(cfg *config.Config, id string, now time.Time) (*Entry, error) {
	if id == "" {
		return NextRenewal(cfg, now)
	}
	rec, err := cfg.CertificateByID(id)
	if err != nil {
		return nil, err
	}
	return LoadEntry(cfg, rec)
}

func Snapshot(cfg *config.Config, now time.Time) []Status {
	statuses := make([]Status, 0, len(cfg.Certificates))
	for i := range cfg.Certificates {
		rec := &cfg.Certificates[i]
		status := Status{ID: rec.ID, CertFile: rec.CertFile}
		entry, err := LoadEntry(cfg, rec)
		if err != nil {
			status.Error = err.Error()
			statuses = append(statuses, status)
			continue
		}
		leaf := entry.Chain.Leaf
		status.Serial = leaf.SerialNumber.Text(16)
		status.NotBefore = leaf.NotBefore.UTC()
		status.NotAfter = leaf.NotAfter.UTC()
		status.RenewAfter = leaf.NotAfter.Add(-rec.RenewBeforeDuration()).UTC()
		status.Due = !now.Before(status.RenewAfter)
		status.DNSNames = append([]string(nil), leaf.DNSNames...)
		status.ChainLength = len(entry.Chain.Certs)
		statuses = append(statuses, status)
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].ID < statuses[j].ID })
	return statuses
}
