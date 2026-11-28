package repository

import (
	"path"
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

type Options struct {
	Now             func() time.Time
	TrustedBuilders []string
}

type PublishInput struct {
	Name             string
	Version          string
	Actor            string
	Filename         string
	Archive          []byte
	Provenance       []byte
	MaterialContents map[string][]byte
}

type versionRecord struct {
	info             VersionInfo
	archive          []byte
	provenance       []byte
	materialContents map[string][]byte
}

type packageRecord struct {
	name      string
	createdAt time.Time
	updatedAt time.Time
	versions  map[string]*versionRecord
}

type Store struct {
	mu       sync.RWMutex
	packages map[string]*packageRecord
	verifier *Verifier
	now      func() time.Time
}

func NewStore() *Store {
	return NewStoreWithOptions(Options{})
}

func NewStoreWithClock(now func() time.Time) *Store {
	return NewStoreWithOptions(Options{Now: now})
}

func NewStoreWithOptions(options Options) *Store {
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Store{
		packages: make(map[string]*packageRecord),
		verifier: NewVerifierWithClock(options.TrustedBuilders, options.Now),
		now:      options.Now,
	}
}

func (s *Store) Publish(input PublishInput) (VersionInfo, error) {
	if !packageNamePattern.MatchString(input.Name) {
		return VersionInfo{}, NewError(CodeInvalidName, "invalid package name")
	}
	if !versionPattern.MatchString(input.Version) {
		return VersionInfo{}, NewError(CodeInvalidVersion, "invalid package version")
	}

	artifact, err := InspectArchive(input.Archive)
	if err != nil {
		return VersionInfo{}, err
	}
	artifact.Filename = cleanUploadFilename(input.Filename, input.Name, input.Version)

	provenance := Provenance{}
	if len(input.Provenance) > 0 {
		provenance, err = ParseProvenance(input.Provenance)
		if err != nil {
			return VersionInfo{}, NewError(CodeInvalidMetadata, err.Error())
		}
	}
	materialContents := cloneContents(input.MaterialContents)
	summary, verification := s.verifier.Verify(VerifyInput{
		Artifact:         artifact,
		Provenance:       provenance,
		MaterialContents: materialContents,
	})

	now := s.now().UTC()
	info := VersionInfo{
		Name:         input.Name,
		Version:      input.Version,
		PublishedAt:  now,
		PublishedBy:  input.Actor,
		Artifact:     artifact,
		Provenance:   summary,
		Verification: verification,
		Channel:      verification.Channel,
	}
	if info.PublishedBy == "" {
		info.PublishedBy = "anonymous"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pkg := s.packages[input.Name]
	if pkg == nil {
		pkg = &packageRecord{
			name:      input.Name,
			createdAt: now,
			updatedAt: now,
			versions:  make(map[string]*versionRecord),
		}
		s.packages[input.Name] = pkg
	}
	if _, exists := pkg.versions[input.Version]; exists {
		return VersionInfo{}, NewError(CodeAlreadyExists,
			"version "+input.Version+" of package "+input.Name+" already exists")
	}
	pkg.versions[input.Version] = &versionRecord{
		info:             info,
		archive:          append([]byte(nil), input.Archive...),
		provenance:       append([]byte(nil), input.Provenance...),
		materialContents: cloneContents(materialContents),
	}
	pkg.updatedAt = now
	return cloneVersion(info), nil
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

func (s *Store) Version(name, version string) (VersionInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return VersionInfo{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	record := pkg.versions[version]
	if record == nil {
		return VersionInfo{}, NewError(CodeNotFound,
			"version "+version+" of package "+name+" was not found")
	}
	return cloneVersion(record.info), nil
}

func (s *Store) DownloadStable(name, version string) (ArtifactEvidence, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return ArtifactEvidence{}, nil, NewError(CodeNotFound, "package "+name+" was not found")
	}
	record := pkg.versions[version]
	if record == nil {
		return ArtifactEvidence{}, nil, NewError(CodeNotFound,
			"version "+version+" of package "+name+" was not found")
	}
	if record.info.Channel != ChannelStable {
		return ArtifactEvidence{}, nil, NewError(CodeNotStable,
			"version "+version+" of package "+name+
				" is not available in the stable channel because provenance verification did not pass")
	}
	return cloneArtifact(record.info.Artifact), append([]byte(nil), record.archive...), nil
}

func (s *Store) DownloadCandidate(name, version string) (ArtifactEvidence, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return ArtifactEvidence{}, nil, NewError(CodeNotFound, "package "+name+" was not found")
	}
	record := pkg.versions[version]
	if record == nil {
		return ArtifactEvidence{}, nil, NewError(CodeNotFound,
			"version "+version+" of package "+name+" was not found")
	}
	return cloneArtifact(record.info.Artifact), append([]byte(nil), record.archive...), nil
}

func (s *Store) LatestStable(name string) (VersionInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pkg := s.packages[name]
	if pkg == nil {
		return VersionInfo{}, NewError(CodeNotFound, "package "+name+" was not found")
	}
	record := latestStableRecord(pkg)
	if record == nil {
		return VersionInfo{}, NewError(CodeNotStable,
			"package "+name+" has no release in the stable channel")
	}
	return cloneVersion(record.info), nil
}

func (s *Store) StableReleases() []StableRelease {
	s.mu.RLock()
	defer s.mu.RUnlock()

	releases := make([]StableRelease, 0)
	for _, pkg := range s.packages {
		for _, record := range pkg.versions {
			if record.info.Channel != ChannelStable {
				continue
			}
			releases = append(releases, StableRelease{
				Package:     record.info.Name,
				Version:     record.info.Version,
				PublishedAt: record.info.PublishedAt,
				Artifact:    record.info.Artifact.SHA256,
				BuilderID:   record.info.Provenance.BuilderID,
				ReleaseURL:  "/releases/" + record.info.Name + "/" + record.info.Version,
			})
		}
	}
	sort.Slice(releases, func(i, j int) bool {
		if releases[i].Package == releases[j].Package {
			return releases[i].Version < releases[j].Version
		}
		return releases[i].Package < releases[j].Package
	})
	return releases
}

func packageInfo(pkg *packageRecord) PackageInfo {
	info := PackageInfo{
		Name:      pkg.name,
		CreatedAt: pkg.createdAt,
		UpdatedAt: pkg.updatedAt,
		Versions:  make([]VersionInfo, 0, len(pkg.versions)),
	}
	for _, record := range pkg.versions {
		info.Versions = append(info.Versions, cloneVersion(record.info))
	}
	sort.Slice(info.Versions, func(i, j int) bool {
		return info.Versions[i].Version < info.Versions[j].Version
	})
	if stable := latestStableRecord(pkg); stable != nil {
		info.LatestStable = stable.info.Version
	}
	return info
}

func latestStableRecord(pkg *packageRecord) *versionRecord {
	var latest *versionRecord
	for _, record := range pkg.versions {
		if record.info.Channel != ChannelStable {
			continue
		}
		if latest == nil || record.info.PublishedAt.After(latest.info.PublishedAt) {
			latest = record
		}
	}
	return latest
}

func cloneVersion(info VersionInfo) VersionInfo {
	info.Artifact = cloneArtifact(info.Artifact)
	info.Provenance.Materials = append([]Material(nil), info.Provenance.Materials...)
	info.Provenance.MissingFields = append([]string(nil), info.Provenance.MissingFields...)
	info.Verification.Problems = append([]string(nil), info.Verification.Problems...)
	return info
}

func cloneArtifact(artifact ArtifactEvidence) ArtifactEvidence {
	artifact.Files = append([]FileEvidence(nil), artifact.Files...)
	return artifact
}

func cloneContents(contents map[string][]byte) map[string][]byte {
	if len(contents) == 0 {
		return nil
	}
	cloned := make(map[string][]byte, len(contents))
	for name, data := range contents {
		cloned[name] = append([]byte(nil), data...)
	}
	return cloned
}

func cleanUploadFilename(filename, name, version string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(filename), `\`, "/")
	cleaned = path.Base(cleaned)
	cleaned = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return -1
		}
		return character
	}, cleaned)
	if cleaned == "" || cleaned == "." || cleaned == ".." || cleaned == "/" {
		return name + "-" + version + ".tar"
	}
	if runes := []rune(cleaned); len(runes) > 200 {
		cleaned = string(runes[:200])
	}
	return cleaned
}
