package service

import (
	"errors"
	"fmt"
	"os"
	"time"

	"pkgrepo/internal/store"
)

// Cooling-off specific errors.
var (
	ErrPendingExists    = errors.New("a pending deletion request already exists")
	ErrNotRevocable     = errors.New("deletion request is no longer revocable")
	ErrTooSoon          = errors.New("cooling-off period has not elapsed yet")
	ErrDifferentAccount = errors.New("confirmation requires a different account than the requester")
	ErrNotConfirmable   = errors.New("deletion request cannot be confirmed")
)

// ErrReferenced means the package is still used by a running build and
// therefore cannot leave the cooling-off period into completed deletion.
type ErrReferenced struct {
	Builds []store.Build
}

func (e *ErrReferenced) Error() string {
	return fmt.Sprintf("package is referenced by %d running build(s)", len(e.Builds))
}

// Impact lists the downloads and builds affected by a package deletion.
type Impact struct {
	Downloads []store.DownloadRecord `json:"downloads"`
	Builds    []store.Build          `json:"builds"`
	// ReferencedBy lists running builds that currently block deletion.
	ReferencedBy []store.Build `json:"referenced_by"`
}

func (s *Service) impactLocked(name, version string) Impact {
	ref := store.PackageRef{Name: name, Version: version}
	var imp Impact
	for _, dl := range s.st.SnapshotLocked().Downloads {
		if dl.Name == name && dl.Version == version {
			imp.Downloads = append(imp.Downloads, dl)
		}
	}
	for _, b := range s.st.SnapshotLocked().Builds {
		for _, used := range b.Uses {
			if used == ref {
				imp.Builds = append(imp.Builds, b)
				if b.State == "running" {
					imp.ReferencedBy = append(imp.ReferencedBy, b)
				}
				break
			}
		}
	}
	return imp
}

// RequestDeletion moves an active package into pending_delete and opens a
// revocable cooling-off window. The affected downloads and builds are
// returned alongside the new request.
func (s *Service) RequestDeletion(name, version, requester string) (*store.DeleteRequest, Impact, error) {
	if err := validNameVersion(name, version); err != nil {
		return nil, Impact{}, err
	}
	if requester == "" {
		return nil, Impact{}, errors.New("requester is required")
	}
	s.st.Lock()
	defer s.st.Unlock()

	pkg, ok := s.st.GetPackageLocked(name, version)
	if !ok || pkg.Status == store.StatusDeleted {
		return nil, Impact{}, ErrNotFound
	}
	if pkg.Status == store.StatusPending {
		return nil, Impact{}, fmt.Errorf("%w: %s@%s", ErrPendingExists, name, version)
	}

	now := s.now()
	req := &store.DeleteRequest{
		ID:        fmt.Sprintf("d-%d", s.st.NextSeqLocked()),
		Name:      name,
		Version:   version,
		Requester: requester,
		CreatedAt: now,
		ExpiresAt: now.Add(s.cfg.Cooldown),
		Stage:     store.StagePending,
	}
	pkg.Status = store.StatusPending
	s.st.PutPackageLocked(pkg)
	s.st.PutDeleteRequestLocked(req)
	if err := s.st.SaveLocked(); err != nil {
		return nil, Impact{}, err
	}
	imp := s.impactLocked(name, version)
	return cloneRequest(req), imp, nil
}

// Withdraw revokes a request during the cooling-off window. The requester
// themselves or an admin may withdraw; the package returns to active.
func (s *Service) Withdraw(requestID, actor string, actorIsAdmin bool) (*store.DeleteRequest, error) {
	s.st.Lock()
	defer s.st.Unlock()

	req, ok := s.st.GetDeleteRequestLocked(requestID)
	if !ok {
		return nil, ErrNotFound
	}
	s.refreshStageLocked(req)
	if req.Stage != store.StagePending {
		return nil, fmt.Errorf("%w: stage=%s", ErrNotRevocable, req.Stage)
	}
	if actor != req.Requester && !actorIsAdmin {
		return nil, ErrNotRevocable
	}

	req.Stage = store.StageWithdrawn
	withdrawnAt := s.now()
	req.WithdrawnAt = &withdrawnAt
	pkg, ok := s.st.GetPackageLocked(req.Name, req.Version)
	if ok && pkg.Status == store.StatusPending {
		pkg.Status = store.StatusActive
		s.st.PutPackageLocked(pkg)
	}
	if err := s.st.SaveLocked(); err != nil {
		return nil, err
	}
	return cloneRequest(req), nil
}

// Confirm finalizes a deletion after the cooling-off period. It must be run
// by a different privileged account than the requester. A package still
// referenced by a running build cannot complete deletion.
func (s *Service) Confirm(requestID, confirmer string) (*store.DeleteRequest, Impact, error) {
	if confirmer == "" {
		return nil, Impact{}, errors.New("confirmer is required")
	}
	s.st.Lock()
	defer s.st.Unlock()

	req, ok := s.st.GetDeleteRequestLocked(requestID)
	if !ok {
		return nil, Impact{}, ErrNotFound
	}
	s.refreshStageLocked(req)
	if req.Stage != store.StagePending && req.Stage != store.StageExpired {
		return nil, Impact{}, fmt.Errorf("%w: stage=%s", ErrNotConfirmable, req.Stage)
	}
	if req.Stage == store.StagePending {
		return nil, Impact{}, fmt.Errorf("%w: expires at %s", ErrTooSoon, req.ExpiresAt.Format(time.RFC3339))
	}
	if confirmer == req.Requester {
		return nil, Impact{}, ErrDifferentAccount
	}

	imp := s.impactLocked(req.Name, req.Version)
	if len(imp.ReferencedBy) > 0 {
		return nil, imp, &ErrReferenced{Builds: imp.ReferencedBy}
	}

	req.Stage = store.StageConfirmed
	confirmedAt := s.now()
	req.ConfirmedAt = &confirmedAt
	req.Confirmer = confirmer

	pkg, ok := s.st.GetPackageLocked(req.Name, req.Version)
	if !ok || pkg.Status != store.StatusPending {
		return nil, imp, ErrNotConfirmable
	}
	pkg.Status = store.StatusDeleted
	s.st.PutPackageLocked(pkg)
	s.st.PutDeleteRequestLocked(req)
	if err := s.st.SaveLocked(); err != nil {
		return nil, imp, err
	}
	// Remove the payload blob; metadata is retained for audit.
	_ = os.Remove(store.BlobPath(s.dir, pkg.SHA256))
	return cloneRequest(req), imp, nil
}

// refreshStageLocked flips a pending request whose window has elapsed to
// the expired stage, which makes it eligible for confirmation.
func (s *Service) refreshStageLocked(req *store.DeleteRequest) {
	if req.Stage == store.StagePending && !s.now().Before(req.ExpiresAt) {
		req.Stage = store.StageExpired
	}
}

func cloneRequest(in *store.DeleteRequest) *store.DeleteRequest {
	out := *in
	return &out
}
