package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"
)

const (
	shareStatusActive  = "active"
	shareStatusExpired = "expired"
	shareStatusRevoked = "revoked"
	shareStatusAll     = "all"
)

// SharedFile is a file uploaded to the team workspace.
type SharedFile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Directory string    `json:"directory"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"createdAt"`
}

// Share is one public link to a file. Revoked shares remain in the state so
// that the link history and related audit records are never lost.
type Share struct {
	ID           string     `json:"id"`
	FileID       string     `json:"fileId"`
	Owner        string     `json:"owner"`
	CreatedAt    time.Time  `json:"createdAt"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	Revoked      bool       `json:"revoked"`
	RevokedAt    *time.Time `json:"revokedAt,omitempty"`
	RevokedBy    string     `json:"revokedBy,omitempty"`
	RevokeReason string     `json:"revokeReason,omitempty"`
	BatchID      string     `json:"batchId,omitempty"`
}

func (s Share) status(now time.Time) string {
	if s.Revoked {
		return shareStatusRevoked
	}
	if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
		return shareStatusExpired
	}
	return shareStatusActive
}

// ShareFilter selects links by owner, directory subtree, creation window and
// current link status. Zero time bounds mean unbounded.
type ShareFilter struct {
	Owner       string     `json:"owner,omitempty"`
	Directory   string     `json:"directory,omitempty"`
	CreatedFrom *time.Time `json:"createdFrom,omitempty"`
	CreatedTo   *time.Time `json:"createdTo,omitempty"`
	Status      string     `json:"status,omitempty"`
}

func (f ShareFilter) empty() bool {
	return f.Owner == "" && f.Directory == "" &&
		f.CreatedFrom == nil && f.CreatedTo == nil && f.Status == ""
}

func (f ShareFilter) matches(sh Share, file SharedFile, now time.Time) bool {
	if f.Owner != "" && sh.Owner != f.Owner {
		return false
	}
	if f.Directory != "" && !directoryContains(f.Directory, file.Directory) {
		return false
	}
	if f.CreatedFrom != nil && sh.CreatedAt.Before(*f.CreatedFrom) {
		return false
	}
	if f.CreatedTo != nil && sh.CreatedAt.After(*f.CreatedTo) {
		return false
	}
	if f.Status != "" && f.Status != shareStatusAll && sh.status(now) != f.Status {
		return false
	}
	return true
}

// ShareView is the API representation of a share with its computed status.
type ShareView struct {
	ID           string     `json:"id"`
	FileID       string     `json:"fileId"`
	FileName     string     `json:"fileName"`
	Directory    string     `json:"directory"`
	Owner        string     `json:"owner"`
	CreatedAt    time.Time  `json:"createdAt"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	Status       string     `json:"status"`
	RevokedAt    *time.Time `json:"revokedAt,omitempty"`
	RevokedBy    string     `json:"revokedBy,omitempty"`
	RevokeReason string     `json:"revokeReason,omitempty"`
	BatchID      string     `json:"batchId,omitempty"`
	URL          string     `json:"url"`
}

// AffectedFile aggregates the links that would be revoked for one file.
type AffectedFile struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Directory  string   `json:"directory"`
	Owners     []string `json:"owners"`
	ShareCount int      `json:"shareCount"`
}

// RevokePreview is safe to display before committing a batch operation.
type RevokePreview struct {
	FileCount   int            `json:"fileCount"`
	ShareCount  int            `json:"shareCount"`
	Files       []AffectedFile `json:"files"`
	Shares      []ShareView    `json:"shares"`
	Filter      ShareFilter    `json:"filter"`
	PreviewedAt time.Time      `json:"previewedAt"`
}

// AuditShare records the pre-revocation state of one affected link.
type AuditShare struct {
	ID           string     `json:"id"`
	FileID       string     `json:"fileId"`
	FileName     string     `json:"fileName"`
	Directory    string     `json:"directory"`
	Owner        string     `json:"owner"`
	CreatedAt    time.Time  `json:"createdAt"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	StatusBefore string     `json:"statusBefore"`
}

// AuditFile groups the affected links by file for a durable audit record.
type AuditFile struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Directory string   `json:"directory"`
	ShareIDs  []string `json:"shareIds"`
}

// AuditRecord is append-only. It is committed in the same state transaction
// as the revocation it describes.
type AuditRecord struct {
	ID         string       `json:"id"`
	BatchID    string       `json:"batchId"`
	Action     string       `json:"action"`
	Actor      string       `json:"actor"`
	Reason     string       `json:"reason"`
	At         time.Time    `json:"at"`
	Filter     ShareFilter  `json:"filter"`
	FileCount  int          `json:"fileCount"`
	ShareCount int          `json:"shareCount"`
	Files      []AuditFile  `json:"files"`
	Shares     []AuditShare `json:"shares"`
}

// BatchRevokeResult is returned after a successful atomic batch operation.
type BatchRevokeResult struct {
	BatchID    string    `json:"batchId"`
	AuditID    string    `json:"auditId"`
	FileCount  int       `json:"fileCount"`
	ShareCount int       `json:"shareCount"`
	RevokedAt  time.Time `json:"revokedAt"`
	Reason     string    `json:"reason"`
}

func normalizeDirectory(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "/" {
		return "/", nil
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("directory contains a NUL byte")
	}
	for _, part := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
		if part == ".." {
			return "", fmt.Errorf("directory must not contain '..'")
		}
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(raw, "\\", "/"), "/"))
	return cleaned, nil
}

func directoryContains(parent, child string) bool {
	if parent == "/" {
		return true
	}
	return child == parent || strings.HasPrefix(child, parent+"/")
}

func normalizeStatus(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case shareStatusAll:
		return shareStatusAll, nil
	case shareStatusActive, "live", "valid":
		return shareStatusActive, nil
	case shareStatusExpired:
		return shareStatusExpired, nil
	case shareStatusRevoked, "revoke":
		return shareStatusRevoked, nil
	default:
		return "", fmt.Errorf("status must be active, expired, revoked or all")
	}
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return hex.EncodeToString(b[:])
}
