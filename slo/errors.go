package slo

import "errors"

var (
	ErrAppExists      = errors.New("slo: application already registered")
	ErrAppNotFound    = errors.New("slo: application not found")
	ErrEventNotFound  = errors.New("slo: logout event not found")
	ErrSessionUnknown = errors.New("slo: unknown session")

	ErrMalformedToken = errors.New("slo: malformed logout token")
	ErrBadSignature   = errors.New("slo: invalid token signature")
	ErrBadAudience    = errors.New("slo: token audience mismatch")
	ErrIssuedInFuture = errors.New("slo: token issued in the future")
	ErrUnsupportedAlg = errors.New("slo: unsupported token algorithm")
)

const httpStatusOK = 200
