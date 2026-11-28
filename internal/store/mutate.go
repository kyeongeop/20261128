package store

import "fmt"

// Lock/Unlock expose the write lock for service-level transactions that
// need to inspect and mutate state atomically.
func (s *Store) Lock()   { s.mu.Lock() }
func (s *Store) Unlock() { s.mu.Unlock() }

// SnapshotLocked returns the live state. Callers must hold the write lock
// and must not mutate the returned maps while relying on persistence
// ordering; mutations go through the helpers below.
func (s *Store) SnapshotLocked() *State { return s.data }

// SaveLocked persists the current state. Caller must hold the write lock.
func (s *Store) SaveLocked() error { return s.persistLocked() }

// NextSeqLocked returns a monotonic id sequence. Caller holds the write lock.
func (s *Store) NextSeqLocked() int64 { return s.nextSeqLocked() }

// PutPackageLocked inserts or replaces a package version.
func (s *Store) PutPackageLocked(p *Package) {
	s.data.Packages[pkgKey(p.Name, p.Version)] = p
}

// GetPackageLocked fetches a package version.
func (s *Store) GetPackageLocked(name, version string) (*Package, bool) {
	p, ok := s.data.Packages[pkgKey(name, version)]
	return p, ok
}

// AppendDownloadLocked records a download event.
func (s *Store) AppendDownloadLocked(d DownloadRecord) {
	s.data.Downloads = append(s.data.Downloads, d)
}

// AppendBuildLocked records a build run.
func (s *Store) AppendBuildLocked(b Build) {
	s.data.Builds = append(s.data.Builds, b)
}

// UpdateBuildLocked applies fn to the build with the given id.
func (s *Store) UpdateBuildLocked(id string, fn func(*Build)) (*Build, error) {
	for i := range s.data.Builds {
		if s.data.Builds[i].ID == id {
			fn(&s.data.Builds[i])
			cp := s.data.Builds[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("%w: build %s", ErrNotFound, id)
}

// PutDeleteRequestLocked stores a deletion request.
func (s *Store) PutDeleteRequestLocked(d *DeleteRequest) {
	s.data.Deletes[d.ID] = d
}

// GetDeleteRequestLocked fetches a deletion request by id.
func (s *Store) GetDeleteRequestLocked(id string) (*DeleteRequest, bool) {
	d, ok := s.data.Deletes[id]
	return d, ok
}

// SortedDeleteIDsLocked returns deletion request ids in creation order.
func (s *Store) SortedDeleteIDsLocked() []string {
	return sortedDeleteIDs(s.data.Deletes)
}
