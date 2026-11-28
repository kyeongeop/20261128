package repository

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	tokenPrefix      = "pkgdl_"
	credentialPrefix = "cred_"
	maxNameLength    = 256
	maxUsesLimit     = 100000
)

// Repository is an in-memory package repository. Package versions are
// immutable once added, and credentials are consumed atomically.
type Repository struct {
	mu       sync.RWMutex
	versions map[string]Version
	creds    map[string]*Credential
	byToken  map[[32]byte]string
	now      func() time.Time
	random   func([]byte) (int, error)
}

// Option customizes a Repository.
type Option func(*Repository)

// WithClock replaces the clock used for expiry and credential timestamps.
func WithClock(clock func() time.Time) Option {
	return func(r *Repository) {
		if clock != nil {
			r.now = clock
		}
	}
}

// WithRandomSource replaces crypto/rand.Reader. It is mainly useful for
// deterministic tests.
func WithRandomSource(read func([]byte) (int, error)) Option {
	return func(r *Repository) {
		if read != nil {
			r.random = read
		}
	}
}

// NewRepository creates an empty repository.
func NewRepository(opts ...Option) *Repository {
	r := &Repository{
		versions: make(map[string]Version),
		creds:    make(map[string]*Credential),
		byToken:  make(map[[32]byte]string),
		now:      time.Now,
		random:   rand.Read,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Now returns the repository clock in UTC.
func (r *Repository) Now() time.Time {
	return r.now().UTC()
}

func versionKey(name, version string) string {
	return name + "\x00" + version
}

func validLabel(value string) bool {
	if value == "" || len(value) > maxNameLength || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// AddVersion adds an immutable package version. It rejects unsafe archive
// paths, duplicate paths, and malformed file modes.
func (r *Repository) AddVersion(v Version) error {
	if !validLabel(v.Package) || !validLabel(v.Version) {
		return fmt.Errorf("%w: package and version must be non-empty and at most %d bytes", ErrInvalidInput, maxNameLength)
	}
	if len(v.Files) == 0 {
		return fmt.Errorf("%w: package version must contain at least one file", ErrInvalidInput)
	}

	files := make([]File, 0, len(v.Files))
	seen := make(map[string]struct{}, len(v.Files))
	for _, f := range v.Files {
		if !safeArchivePath(f.Path) {
			return fmt.Errorf("%w: unsafe package file path %q", ErrInvalidInput, f.Path)
		}
		if _, ok := seen[f.Path]; ok {
			return fmt.Errorf("%w: duplicate package file path %q", ErrInvalidInput, f.Path)
		}
		if f.Mode < 0 || f.Mode > 0o777 {
			return fmt.Errorf("%w: invalid mode for %q", ErrInvalidInput, f.Path)
		}
		if f.Mode == 0 {
			f.Mode = 0o644
		}
		f.Data = append([]byte(nil), f.Data...)
		files = append(files, f)
		seen[f.Path] = struct{}{}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	if v.CreatedAt.IsZero() {
		v.CreatedAt = r.now().UTC()
	}
	v.Files = files
	v.CreatedAt = v.CreatedAt.UTC()

	r.mu.Lock()
	defer r.mu.Unlock()
	key := versionKey(v.Package, v.Version)
	if _, exists := r.versions[key]; exists {
		return fmt.Errorf("%w: package version already exists", ErrInvalidInput)
	}
	r.versions[key] = v
	return nil
}

func safeArchivePath(name string) bool {
	if name == "" || name == "." || strings.HasPrefix(name, "/") ||
		strings.Contains(name, "\\") || strings.ContainsRune(name, '\x00') {
		return false
	}
	cleaned := path.Clean(name)
	return cleaned == name && cleaned != "." && !strings.HasPrefix(cleaned, "../") &&
		!strings.HasPrefix(cleaned, "/")
}

// Version returns a defensive copy of a package version.
func (r *Repository) Version(name, version string) (Version, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.versions[versionKey(name, version)]
	if !ok {
		return Version{}, ErrPackageNotFound
	}
	return cloneVersion(v), nil
}

func cloneVersion(v Version) Version {
	v.Files = append([]File(nil), v.Files...)
	for i := range v.Files {
		v.Files[i].Data = append([]byte(nil), v.Files[i].Data...)
	}
	return v
}

// IssueParams describes a credential to issue.
type IssueParams struct {
	Package   string
	Version   string
	Purpose   string
	ExpiresAt time.Time
	MaxUses   int
}

// IssueCredential creates a credential bound to one package version, one
// purpose, an absolute expiry time, and a maximum number of requests. A
// MaxUses value of 1 is the one-time mode.
func (r *Repository) IssueCredential(p IssueParams) (IssuedCredential, error) {
	if !validLabel(p.Package) || !validLabel(p.Version) || !validLabel(p.Purpose) {
		return IssuedCredential{}, fmt.Errorf("%w: package, version, and purpose are required", ErrInvalidInput)
	}
	if p.MaxUses < 1 || p.MaxUses > maxUsesLimit {
		return IssuedCredential{}, fmt.Errorf("%w: max_uses must be between 1 and %d", ErrInvalidInput, maxUsesLimit)
	}
	now := r.now().UTC()
	if p.ExpiresAt.IsZero() || !p.ExpiresAt.After(now) {
		return IssuedCredential{}, fmt.Errorf("%w: expiry must be in the future", ErrInvalidInput)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.versions[versionKey(p.Package, p.Version)]; !ok {
		return IssuedCredential{}, ErrPackageNotFound
	}

	var token string
	var digest [32]byte
	for {
		raw := make([]byte, 32)
		if _, err := r.random(raw); err != nil {
			return IssuedCredential{}, fmt.Errorf("generate token: %w", err)
		}
		token = tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
		digest = sha256.Sum256([]byte(token))
		if _, collision := r.byToken[digest]; !collision {
			break
		}
	}

	id, err := r.newID()
	if err != nil {
		return IssuedCredential{}, err
	}
	expires := p.ExpiresAt.UTC()
	cred := &Credential{
		ID:        id,
		Package:   p.Package,
		Version:   p.Version,
		Purpose:   p.Purpose,
		ExpiresAt: expires,
		MaxUses:   p.MaxUses,
		CreatedAt: now,
		tokenHash: digest,
	}
	r.creds[id] = cred
	r.byToken[digest] = id
	return IssuedCredential{Credential: credentialInfo(cred), Token: token}, nil
}

func (r *Repository) newID() (string, error) {
	for {
		raw := make([]byte, 16)
		if _, err := r.random(raw); err != nil {
			return "", fmt.Errorf("generate credential id: %w", err)
		}
		id := credentialPrefix + base64.RawURLEncoding.EncodeToString(raw)
		if _, exists := r.creds[id]; !exists {
			return id, nil
		}
	}
}

// AcquireDownload atomically validates and consumes one use of a credential.
// packageName and version, and requestedPurpose may be empty when the token is
// used as the sole selector. When supplied, they must match the credential.
func (r *Repository) AcquireDownload(token, packageName, version, requestedPurpose string) (DownloadGrant, error) {
	if token == "" {
		return DownloadGrant{}, ErrInvalidCredential
	}
	digest := sha256.Sum256([]byte(token))

	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.byToken[digest]
	if !ok {
		return DownloadGrant{}, ErrInvalidCredential
	}
	cred, ok := r.creds[id]
	if !ok {
		return DownloadGrant{}, ErrInvalidCredential
	}
	if cred.RevokedAt != nil {
		return DownloadGrant{}, ErrCredentialRevoked
	}
	if !r.now().Before(cred.ExpiresAt) {
		return DownloadGrant{}, ErrCredentialExpired
	}
	if requestedPurpose != "" && requestedPurpose != cred.Purpose {
		return DownloadGrant{}, ErrPurposeMismatch
	}
	if packageName != "" && packageName != cred.Package {
		return DownloadGrant{}, ErrPackageMismatch
	}
	if version != "" && version != cred.Version {
		return DownloadGrant{}, ErrPackageMismatch
	}
	if cred.Used >= cred.MaxUses {
		return DownloadGrant{}, ErrCredentialExhausted
	}
	v, ok := r.versions[versionKey(cred.Package, cred.Version)]
	if !ok {
		return DownloadGrant{}, ErrPackageNotFound
	}

	cred.Used++
	return DownloadGrant{Credential: credentialInfo(cred), Version: cloneVersion(v)}, nil
}

// GetCredential looks up credential metadata by ID.
func (r *Repository) GetCredential(id string) (CredentialInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cred, ok := r.creds[id]
	if !ok {
		return CredentialInfo{}, ErrCredentialNotFound
	}
	return credentialInfo(cred), nil
}

// RevokeCredential revokes a credential. It is idempotent, and existing
// download streams are deliberately unaffected because they no longer consult
// credential state after AcquireDownload succeeds.
func (r *Repository) RevokeCredential(id string) (CredentialInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cred, ok := r.creds[id]
	if !ok {
		return CredentialInfo{}, ErrCredentialNotFound
	}
	if cred.RevokedAt == nil {
		now := r.now().UTC()
		cred.RevokedAt = &now
	}
	return credentialInfo(cred), nil
}

func credentialInfo(c *Credential) CredentialInfo {
	remaining := c.MaxUses - c.Used
	if remaining < 0 {
		remaining = 0
	}
	info := CredentialInfo{
		ID:            c.ID,
		Package:       c.Package,
		Version:       c.Version,
		Purpose:       c.Purpose,
		ExpiresAt:     c.ExpiresAt,
		MaxUses:       c.MaxUses,
		Used:          c.Used,
		RemainingUses: remaining,
		CreatedAt:     c.CreatedAt,
	}
	if c.RevokedAt != nil {
		revoked := *c.RevokedAt
		info.RevokedAt = &revoked
	}
	return info
}
