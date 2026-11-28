package repository

import "errors"

var (
	ErrPackageNotFound     = errors.New("package version not found")
	ErrCredentialNotFound  = errors.New("download credential not found")
	ErrCredentialExpired   = errors.New("download credential expired")
	ErrCredentialRevoked   = errors.New("download credential revoked")
	ErrCredentialExhausted = errors.New("download credential exhausted")
	ErrPurposeMismatch     = errors.New("download credential purpose mismatch")
	ErrPackageMismatch     = errors.New("download credential is for another package version")
	ErrInvalidCredential   = errors.New("invalid download credential")
	ErrInvalidInput        = errors.New("invalid input")
)
