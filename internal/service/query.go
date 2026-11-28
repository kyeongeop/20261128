package service

import (
	"sort"

	"pkgrepo/internal/store"
)

// ListPackages returns all non-deleted package versions, sorted by name.
func (s *Service) ListPackages() []store.Package {
	s.st.Lock()
	defer s.st.Unlock()
	snap := s.st.SnapshotLocked()
	out := make([]store.Package, 0, len(snap.Packages))
	for _, p := range snap.Packages {
		if p.Status != store.StatusDeleted {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// GetPackage returns one package version and its current status.
func (s *Service) GetPackage(name, version string) (*store.Package, error) {
	if err := validNameVersion(name, version); err != nil {
		return nil, err
	}
	s.st.Lock()
	defer s.st.Unlock()
	pkg, ok := s.st.GetPackageLocked(name, version)
	if !ok || pkg.Status == store.StatusDeleted {
		return nil, ErrNotFound
	}
	cp := *pkg
	return &cp, nil
}

// GetRequest returns one deletion request with its up-to-date stage.
func (s *Service) GetRequest(id string) (*store.DeleteRequest, Impact, error) {
	s.st.Lock()
	defer s.st.Unlock()
	req, ok := s.st.GetDeleteRequestLocked(id)
	if !ok {
		return nil, Impact{}, ErrNotFound
	}
	s.refreshStageLocked(req)
	if req.Stage == store.StageExpired || req.Stage == store.StagePending {
		if err := s.st.SaveLocked(); err != nil {
			return nil, Impact{}, err
		}
	}
	imp := s.impactLocked(req.Name, req.Version)
	return cloneRequest(req), imp, nil
}

// ListRequests returns all deletion requests in creation order.
func (s *Service) ListRequests() []store.DeleteRequest {
	s.st.Lock()
	defer s.st.Unlock()
	ids := s.st.SortedDeleteIDsLocked()
	out := make([]store.DeleteRequest, 0, len(ids))
	for _, id := range ids {
		req, _ := s.st.GetDeleteRequestLocked(id)
		s.refreshStageLocked(req)
		out = append(out, *cloneRequest(req))
	}
	_ = s.st.SaveLocked()
	return out
}

// ImpactFor returns the affected downloads/builds for a package version.
func (s *Service) ImpactFor(name, version string) (Impact, error) {
	if err := validNameVersion(name, version); err != nil {
		return Impact{}, err
	}
	s.st.Lock()
	defer s.st.Unlock()
	if _, ok := s.st.GetPackageLocked(name, version); !ok {
		return Impact{}, ErrNotFound
	}
	return s.impactLocked(name, version), nil
}
