package repository

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	packageNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	versionPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
)

type versionRecord struct {
	info    VersionInfo
	archive []byte
}

type packageRecord struct {
	name       string
	createdAt  time.Time
	updatedAt  time.Time
	quarantine *QuarantineInfo
	versions   map[string]*versionRecord
}

type Store struct {
	mu       sync.RWMutex
	packages map[string]*packageRecord
	audit    []AuditEvent
	now      func() time.Time
}

func NewStore() *Store {
	return NewStoreWithClock(time.Now)
}

func NewStoreWithClock(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{
		packages: make(map[string]*packageRecord),
		audit:    make([]AuditEvent, 0),
		now:      now,
	}
}

func (s *Store) Publish(name, version, actor string, data []byte) (VersionInfo, error) {
	if !packageNamePattern.MatchString(name) {
		return VersionInfo{}, NewError(CodeInvalidName, "invalid package name")
	}
	if !versionPattern.MatchString(version) {
		return VersionInfo{}, NewError(CodeInvalidVersion, "invalid package version")
	}
	evidence, err := InspectArchive(data)
	if err != nil {
		return VersionInfo{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	pkg := s.packages[name]
	if pkg == nil {
		pkg = &packageRecord{
			name:      name,
			createdAt: now,
			updatedAt: now,
			versions:  make(map[string]*versionRecord),
		}
		s.packages[name] = pkg
	}
	if pkg.quarantine != nil {
		return VersionInfo{}, NewError(CodeQuarantined,
			"package "+name+" is quarantined; new versions cannot be published")
	}
	if _, exists := pkg.versions[version]; exists {
		return VersionInfo{}, NewError(CodeAlreadyExists,
			"version "+version+" of package "+name+" already exists")
	}

	info := VersionInfo{
		Version:     version,
		PublishedAt: now,
		PublishedBy: actor,
		Archive:     evidence,
	}
	pkg.versions[version] = &versionRecord{
		info:    info,
		archive: append([]byte(nil), data...),
	}
	pkg.updatedAt = now
	s.appendAuditLocked(AuditEvent{
		At:      now,
		Action:  ActionPublish,
		Actor:   actor,
		Package: name,
		Version: version,
	})
	return cloneVersionInfo(info), nil
}

func (s *Store) Package(name string) (PackageInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return PackageInfo{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	return packageInfo(pkg), nil
}

func (s *Store) Download(name, version string) (Archive, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return Archive{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	if pkg.quarantine != nil {
		return Archive{}, NewError(CodeQuarantined,
			"package "+name+" is quarantined; downloads are disabled pending security review")
	}
	record := pkg.versions[version]
	if record == nil {
		return Archive{}, NewError(CodeNotFound,
			"version "+version+" of package "+name+" was not found")
	}
	return archiveSnapshot(name, record), nil
}

func (s *Store) Quarantine(name, actor, reason string) (PackageInfo, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return PackageInfo{}, NewError(CodeReasonRequired, "quarantine reason is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pkg := s.packages[name]
	if pkg == nil {
		return PackageInfo{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	if pkg.quarantine != nil {
		return PackageInfo{}, NewError(CodeAlreadyQuarantined, "package "+name+" is already quarantined")
	}

	now := s.now().UTC()
	pkg.quarantine = &QuarantineInfo{
		Reason:        reason,
		QuarantinedBy: actor,
		QuarantinedAt: now,
	}
	pkg.updatedAt = now
	s.appendAuditLocked(AuditEvent{
		At:      now,
		Action:  ActionQuarantine,
		Actor:   actor,
		Package: name,
		Reason:  reason,
	})
	return packageInfo(pkg), nil
}

func (s *Store) Unquarantine(name, actor, reason string) (PackageInfo, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return PackageInfo{}, NewError(CodeReasonRequired, "release reason is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pkg := s.packages[name]
	if pkg == nil {
		return PackageInfo{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	if pkg.quarantine == nil {
		return PackageInfo{}, NewError(CodeNotQuarantined, "package "+name+" is not quarantined")
	}

	now := s.now().UTC()
	pkg.quarantine = nil
	pkg.updatedAt = now
	s.appendAuditLocked(AuditEvent{
		At:      now,
		Action:  ActionUnquarantine,
		Actor:   actor,
		Package: name,
		Reason:  reason,
	})
	return packageInfo(pkg), nil
}

func (s *Store) ExportEvidence(name, actor string) (EvidenceBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return EvidenceBundle{}, NewError(CodeNotFound, "package "+name+" was not found")
	}

	bundle := EvidenceBundle{
		Manifest: EvidenceManifest{
			Schema:     "internal-package-evidence/v1",
			ExportedAt: s.now().UTC(),
			ExportedBy: actor,
			Package:    packageInfo(pkg),
		},
		Audit:    make([]AuditEvent, 0),
		Archives: make(map[string][]byte, len(pkg.versions)),
	}
	for _, event := range s.audit {
		if event.Package == name {
			bundle.Audit = append(bundle.Audit, event)
		}
	}
	for version, record := range pkg.versions {
		bundle.Archives[version] = append([]byte(nil), record.archive...)
	}
	return bundle, nil
}

func (s *Store) AdminOverride(name, version, actor, reason string) (Archive, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return Archive{}, NewError(CodeReasonRequired, "override reason is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pkg := s.packages[name]
	if pkg == nil {
		return Archive{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	if pkg.quarantine == nil {
		return Archive{}, NewError(CodeNotQuarantined,
			"package "+name+" is not quarantined; use the normal download endpoint")
	}
	record := pkg.versions[version]
	if record == nil {
		return Archive{}, NewError(CodeNotFound,
			"version "+version+" of package "+name+" was not found")
	}

	s.appendAuditLocked(AuditEvent{
		At:      s.now().UTC(),
		Action:  ActionAdminOverride,
		Actor:   actor,
		Package: name,
		Version: version,
		Reason:  reason,
	})
	return archiveSnapshot(name, record), nil
}

func (s *Store) appendAuditLocked(event AuditEvent) {
	event.Sequence = len(s.audit) + 1
	s.audit = append(s.audit, event)
}

func packageInfo(pkg *packageRecord) PackageInfo {
	info := PackageInfo{
		Name:      pkg.name,
		Status:    StatusActive,
		CreatedAt: pkg.createdAt,
		UpdatedAt: pkg.updatedAt,
		Versions:  make([]VersionInfo, 0, len(pkg.versions)),
	}
	if pkg.quarantine != nil {
		quarantine := *pkg.quarantine
		info.Status = StatusQuarantined
		info.Quarantine = &quarantine
	}
	versions := make([]string, 0, len(pkg.versions))
	for version := range pkg.versions {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	for _, version := range versions {
		info.Versions = append(info.Versions, cloneVersionInfo(pkg.versions[version].info))
	}
	return info
}

func cloneVersionInfo(info VersionInfo) VersionInfo {
	info.Archive.Files = append([]FileEvidence(nil), info.Archive.Files...)
	return info
}

func archiveSnapshot(name string, record *versionRecord) Archive {
	return Archive{
		Version:  record.info.Version,
		Filename: name + "-" + record.info.Version + ".tar",
		SHA256:   record.info.Archive.SHA256,
		Data:     append([]byte(nil), record.archive...),
	}
}
