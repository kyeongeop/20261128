package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrEmptyFilter      = errors.New("at least one filter is required")
	ErrNoMatchingShares = errors.New("no active or expired shares match the filter")
	ErrShareNotFound    = errors.New("share not found")
	ErrForbidden        = errors.New("only the share owner can revoke this link")
	ErrInvalidTTL       = errors.New("ttl must be 1h, 1d, 7d, permanent or empty")
	ErrReasonRequired   = errors.New("a revocation reason is required")
	ErrReasonTooLong    = errors.New("the revocation reason is too long")
)

// CountMismatchError prevents a stale preview from revoking a different set
// of links after another administrator has changed the workspace.
type CountMismatchError struct {
	ExpectedFiles  *int
	ExpectedShares *int
	ActualFiles    int
	ActualShares   int
}

func (e *CountMismatchError) Error() string {
	return fmt.Sprintf("the affected set changed: got %d files and %d shares", e.ActualFiles, e.ActualShares)
}

type persistedState struct {
	Version int           `json:"version"`
	Files   []SharedFile  `json:"files"`
	Shares  []Share       `json:"shares"`
	Audits  []AuditRecord `json:"audits"`
}

// Store keeps the complete workspace in one JSON state file. A batch revoke
// and its audit record therefore share one atomic rename as their commit
// point. Share records are never deleted, even after revocation.
type Store struct {
	dir    string
	now    func() time.Time
	mu     sync.Mutex
	files  map[string]SharedFile
	shares map[string]Share
	audits []AuditRecord
}

func OpenStore(dir string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o750); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	s := &Store{
		dir:    dir,
		now:    now,
		files:  make(map[string]SharedFile),
		shares: make(map[string]Share),
		audits: make([]AuditRecord, 0),
	}
	data, err := os.ReadFile(s.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	var state persistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	for _, file := range state.Files {
		if file.ID == "" {
			return nil, errors.New("state contains a file without an id")
		}
		s.files[file.ID] = file
	}
	for _, share := range state.Shares {
		if share.ID == "" {
			return nil, errors.New("state contains a share without an id")
		}
		s.shares[share.ID] = share
	}
	s.audits = append(s.audits, state.Audits...)
	return s, nil
}

func (s *Store) statePath() string         { return filepath.Join(s.dir, "state.json") }
func (s *Store) filePath(id string) string { return filepath.Join(s.dir, "files", id) }

func (s *Store) saveLocked() error {
	state := persistedState{
		Version: 1,
		Files:   make([]SharedFile, 0, len(s.files)),
		Shares:  make([]Share, 0, len(s.shares)),
		Audits:  append([]AuditRecord(nil), s.audits...),
	}
	for _, file := range s.files {
		state.Files = append(state.Files, file)
	}
	for _, share := range s.shares {
		state.Shares = append(state.Shares, share)
	}
	sort.Slice(state.Files, func(i, j int) bool { return state.Files[i].ID < state.Files[j].ID })
	sort.Slice(state.Shares, func(i, j int) bool { return state.Shares[i].ID < state.Shares[j].ID })
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	return writeFileAtomic(s.statePath(), data, 0o600)
}

func writeFileAtomic(target string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	ok = true
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	// The rename is the commit point. Syncing the directory improves crash
	// durability, but a sync error must not report failure after commit.
	if dir, err := os.Open(filepath.Dir(target)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

type storeSnapshot struct {
	files  map[string]SharedFile
	shares map[string]Share
	audits []AuditRecord
}

func (s *Store) snapshotLocked() storeSnapshot {
	snap := storeSnapshot{
		files:  make(map[string]SharedFile, len(s.files)),
		shares: make(map[string]Share, len(s.shares)),
		audits: append([]AuditRecord(nil), s.audits...),
	}
	for id, file := range s.files {
		snap.files[id] = file
	}
	for id, share := range s.shares {
		snap.shares[id] = share
	}
	return snap
}

func (s *Store) restoreLocked(snap storeSnapshot) {
	s.files = snap.files
	s.shares = snap.shares
	s.audits = snap.audits
}

// AddFile stores file content first and publishes its metadata with an atomic
// state write. A failed metadata commit removes the orphaned content.
func (s *Store) AddFile(name, directory string, content []byte) (SharedFile, error) {
	name = filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	if name == "" || name == "." {
		name = "untitled"
	}
	dir, err := normalizeDirectory(directory)
	if err != nil {
		return SharedFile{}, err
	}
	now := s.now().UTC()
	file := SharedFile{
		ID:        newID(),
		Name:      name,
		Directory: dir,
		Size:      int64(len(content)),
		CreatedAt: now,
	}
	if err := os.WriteFile(s.filePath(file.ID), content, 0o600); err != nil {
		return SharedFile{}, fmt.Errorf("write file content: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[file.ID] = file
	if err := s.saveLocked(); err != nil {
		delete(s.files, file.ID)
		_ = os.Remove(s.filePath(file.ID))
		return SharedFile{}, err
	}
	return file, nil
}

func (s *Store) File(id string) (SharedFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.files[id]
	return file, ok
}

func (s *Store) Files() []SharedFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	files := make([]SharedFile, 0, len(s.files))
	for _, file := range s.files {
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].CreatedAt.Equal(files[j].CreatedAt) {
			return files[i].ID < files[j].ID
		}
		return files[i].CreatedAt.After(files[j].CreatedAt)
	})
	return files
}

func (s *Store) FileContent(id string) ([]byte, error) {
	s.mu.Lock()
	_, ok := s.files[id]
	s.mu.Unlock()
	if !ok {
		return nil, fs.ErrNotExist
	}
	return os.ReadFile(s.filePath(id))
}

// CreateShare creates a permanent link when ttl is empty or permanent.
func (s *Store) CreateShare(fileID, owner, ttl string) (Share, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		owner = "anonymous"
	}
	var lifetime time.Duration
	switch strings.ToLower(strings.TrimSpace(ttl)) {
	case "", "permanent":
	case "1h":
		lifetime = time.Hour
	case "1d":
		lifetime = 24 * time.Hour
	case "7d":
		lifetime = 7 * 24 * time.Hour
	default:
		return Share{}, ErrInvalidTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[fileID]; !ok {
		return Share{}, fs.ErrNotExist
	}
	now := s.now().UTC()
	share := Share{
		ID:        newID(),
		FileID:    fileID,
		Owner:     owner,
		CreatedAt: now,
	}
	if lifetime > 0 {
		expires := now.Add(lifetime)
		share.ExpiresAt = &expires
	}
	s.shares[share.ID] = share
	if err := s.saveLocked(); err != nil {
		delete(s.shares, share.ID)
		return Share{}, err
	}
	return share, nil
}

func (s *Store) Share(id string) (Share, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	share, ok := s.shares[id]
	return share, ok
}

// ShareViews returns all matching links, including revoked links when the
// filter asks for them.
func (s *Store) ShareViews(filter ShareFilter) ([]ShareView, []AffectedFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	shares := make([]Share, 0)
	for _, share := range s.shares {
		file, ok := s.files[share.FileID]
		if !ok || !filter.matches(share, file, now) {
			continue
		}
		shares = append(shares, share)
	}
	sort.Slice(shares, func(i, j int) bool {
		if shares[i].CreatedAt.Equal(shares[j].CreatedAt) {
			return shares[i].ID < shares[j].ID
		}
		return shares[i].CreatedAt.After(shares[j].CreatedAt)
	})
	return s.viewsLocked(shares, now)
}

func (s *Store) viewsLocked(shares []Share, now time.Time) ([]ShareView, []AffectedFile) {
	views := make([]ShareView, 0, len(shares))
	fileMap := make(map[string]*AffectedFile)
	ownerSets := make(map[string]map[string]struct{})
	for _, share := range shares {
		file := s.files[share.FileID]
		view := ShareView{
			ID:           share.ID,
			FileID:       share.FileID,
			FileName:     file.Name,
			Directory:    file.Directory,
			Owner:        share.Owner,
			CreatedAt:    share.CreatedAt,
			ExpiresAt:    share.ExpiresAt,
			Status:       share.status(now),
			RevokedAt:    share.RevokedAt,
			RevokedBy:    share.RevokedBy,
			RevokeReason: share.RevokeReason,
			BatchID:      share.BatchID,
			URL:          "/s/" + share.ID,
		}
		views = append(views, view)
		entry, ok := fileMap[file.ID]
		if !ok {
			entry = &AffectedFile{ID: file.ID, Name: file.Name, Directory: file.Directory}
			fileMap[file.ID] = entry
			ownerSets[file.ID] = make(map[string]struct{})
		}
		entry.ShareCount++
		ownerSets[file.ID][share.Owner] = struct{}{}
	}
	files := make([]AffectedFile, 0, len(fileMap))
	for id, entry := range fileMap {
		for owner := range ownerSets[id] {
			entry.Owners = append(entry.Owners, owner)
		}
		sort.Strings(entry.Owners)
		files = append(files, *entry)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].Directory == files[j].Directory {
			return files[i].Name < files[j].Name
		}
		return files[i].Directory < files[j].Directory
	})
	return views, files
}

// PreviewBatch reports exactly what a subsequent BatchRevoke would change.
// Already-revoked links are excluded even when the filter status is "all".
func (s *Store) PreviewBatch(filter ShareFilter) (RevokePreview, error) {
	if filter.empty() {
		return RevokePreview{}, ErrEmptyFilter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	shares := s.revocableLocked(filter, now)
	views, files := s.viewsLocked(shares, now)
	return RevokePreview{
		FileCount:   len(files),
		ShareCount:  len(views),
		Files:       files,
		Shares:      views,
		Filter:      filter,
		PreviewedAt: now,
	}, nil
}

func (s *Store) revocableLocked(filter ShareFilter, now time.Time) []Share {
	shares := make([]Share, 0)
	for _, share := range s.shares {
		if share.Revoked {
			continue
		}
		file, ok := s.files[share.FileID]
		if !ok || !filter.matches(share, file, now) {
			continue
		}
		shares = append(shares, share)
	}
	sort.Slice(shares, func(i, j int) bool {
		if shares[i].CreatedAt.Equal(shares[j].CreatedAt) {
			return shares[i].ID < shares[j].ID
		}
		return shares[i].CreatedAt.After(shares[j].CreatedAt)
	})
	return shares
}

// BatchRevoke commits every matching link and its audit record together. If
// the state write fails, the in-memory snapshot is restored and no share is
// reported as revoked.
func (s *Store) BatchRevoke(filter ShareFilter, reason, actor string, expectedFiles, expectedShares *int) (BatchRevokeResult, error) {
	if filter.empty() {
		return BatchRevokeResult{}, ErrEmptyFilter
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return BatchRevokeResult{}, ErrReasonRequired
	}
	if utf8.RuneCountInString(reason) > 500 {
		return BatchRevokeResult{}, ErrReasonTooLong
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "admin"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	candidates := s.revocableLocked(filter, now)
	views, files := s.viewsLocked(candidates, now)
	if expectedFiles != nil && *expectedFiles != len(files) {
		return BatchRevokeResult{}, &CountMismatchError{
			ExpectedFiles: expectedFiles, ExpectedShares: expectedShares,
			ActualFiles: len(files), ActualShares: len(views),
		}
	}
	if expectedShares != nil && *expectedShares != len(views) {
		return BatchRevokeResult{}, &CountMismatchError{
			ExpectedFiles: expectedFiles, ExpectedShares: expectedShares,
			ActualFiles: len(files), ActualShares: len(views),
		}
	}
	if len(candidates) == 0 {
		return BatchRevokeResult{}, ErrNoMatchingShares
	}

	batchID := newID()
	auditID := newID()
	auditShares := make([]AuditShare, 0, len(candidates))
	auditFiles := make([]AuditFile, 0, len(files))
	fileIndex := make(map[string]int, len(files))
	for _, file := range files {
		fileIndex[file.ID] = len(auditFiles)
		auditFiles = append(auditFiles, AuditFile{
			ID: file.ID, Name: file.Name, Directory: file.Directory,
			ShareIDs: make([]string, 0, file.ShareCount),
		})
	}
	for _, share := range candidates {
		file := s.files[share.FileID]
		auditShares = append(auditShares, AuditShare{
			ID: share.ID, FileID: share.FileID, FileName: file.Name,
			Directory: file.Directory, Owner: share.Owner,
			CreatedAt: share.CreatedAt, ExpiresAt: share.ExpiresAt,
			StatusBefore: share.status(now),
		})
		if index, ok := fileIndex[file.ID]; ok {
			auditFiles[index].ShareIDs = append(auditFiles[index].ShareIDs, share.ID)
		}
	}
	audit := AuditRecord{
		ID: auditID, BatchID: batchID, Action: "shares.batch_revoke",
		Actor: actor, Reason: reason, At: now, Filter: filter,
		FileCount: len(files), ShareCount: len(views),
		Files: auditFiles, Shares: auditShares,
	}

	snapshot := s.snapshotLocked()
	for _, share := range candidates {
		revokedAt := now
		share.Revoked = true
		share.RevokedAt = &revokedAt
		share.RevokedBy = actor
		share.RevokeReason = reason
		share.BatchID = batchID
		s.shares[share.ID] = share
	}
	s.audits = append(s.audits, audit)
	if err := s.saveLocked(); err != nil {
		s.restoreLocked(snapshot)
		return BatchRevokeResult{}, fmt.Errorf("commit batch revoke: %w", err)
	}
	return BatchRevokeResult{
		BatchID: batchID, AuditID: auditID,
		FileCount: len(files), ShareCount: len(views),
		RevokedAt: now, Reason: reason,
	}, nil
}

// RevokeShare keeps the existing single-link workflow and records it in the
// same audit trail as batch operations.
func (s *Store) RevokeShare(id, actor, reason string) error {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	s.mu.Lock()
	defer s.mu.Unlock()
	share, ok := s.shares[id]
	if !ok {
		return ErrShareNotFound
	}
	if share.Owner != actor {
		return ErrForbidden
	}
	if share.Revoked {
		return nil
	}
	file := s.files[share.FileID]
	now := s.now().UTC()
	statusBefore := share.status(now)
	snapshot := s.snapshotLocked()
	revokedAt := now
	share.Revoked = true
	share.RevokedAt = &revokedAt
	share.RevokedBy = actor
	share.RevokeReason = reason
	s.shares[id] = share
	s.audits = append(s.audits, AuditRecord{
		ID: newID(), BatchID: newID(), Action: "share.revoke",
		Actor: actor, Reason: reason, At: now,
		FileCount: 1, ShareCount: 1,
		Files: []AuditFile{{
			ID: file.ID, Name: file.Name, Directory: file.Directory,
			ShareIDs: []string{share.ID},
		}},
		Shares: []AuditShare{{
			ID: share.ID, FileID: share.FileID, FileName: file.Name,
			Directory: file.Directory, Owner: share.Owner,
			CreatedAt: share.CreatedAt, ExpiresAt: share.ExpiresAt,
			StatusBefore: statusBefore,
		}},
	})
	if err := s.saveLocked(); err != nil {
		s.restoreLocked(snapshot)
		return fmt.Errorf("commit revoke: %w", err)
	}
	return nil
}

func (s *Store) Audits(limit int) []AuditRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.audits) {
		limit = len(s.audits)
	}
	records := make([]AuditRecord, 0, limit)
	for i := len(s.audits) - 1; i >= 0 && len(records) < limit; i-- {
		records = append(records, s.audits[i])
	}
	return records
}
