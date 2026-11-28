package repository

import "time"

// File is one immutable file in a package version.
type File struct {
	Path string
	Mode int64
	Data []byte
}

// Version describes an immutable package version.
type Version struct {
	Package   string
	Version   string
	Files     []File
	CreatedAt time.Time
}

// Credential is the server-side state of a download credential. The token
// itself is never stored after issuance; only the digest in tokenHash is kept.
type Credential struct {
	ID        string
	Package   string
	Version   string
	Purpose   string
	ExpiresAt time.Time
	MaxUses   int
	Used      int
	CreatedAt time.Time
	RevokedAt *time.Time
	tokenHash [32]byte
}

// CredentialInfo is safe to return to callers. It never contains the token or
// its hash.
type CredentialInfo struct {
	ID            string
	Package       string
	Version       string
	Purpose       string
	ExpiresAt     time.Time
	MaxUses       int
	Used          int
	RemainingUses int
	CreatedAt     time.Time
	RevokedAt     *time.Time
}

// IssuedCredential contains a newly created credential and its one-time token.
type IssuedCredential struct {
	Credential CredentialInfo
	Token      string
}

// DownloadGrant is returned by AcquireDownload. The version is an immutable
// snapshot selected at the same time the credential usage is committed.
type DownloadGrant struct {
	Credential CredentialInfo
	Version    Version
}
