package repository

import "errors"

type ErrorCode string

const (
	CodeInvalidName        ErrorCode = "invalid_name"
	CodeInvalidVersion     ErrorCode = "invalid_version"
	CodeInvalidArchive     ErrorCode = "invalid_archive"
	CodeArchiveTooLarge    ErrorCode = "archive_too_large"
	CodeNotFound           ErrorCode = "not_found"
	CodeAlreadyExists      ErrorCode = "already_exists"
	CodeAlreadyQuarantined ErrorCode = "already_quarantined"
	CodeNotQuarantined     ErrorCode = "not_quarantined"
	CodeQuarantined        ErrorCode = "package_quarantined"
	CodeReasonRequired     ErrorCode = "reason_required"
)

type Error struct {
	Code    ErrorCode
	Message string
}

func (e *Error) Error() string {
	return e.Message
}

func NewError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

func ErrorCodeOf(err error) ErrorCode {
	var repositoryError *Error
	if errors.As(err, &repositoryError) {
		return repositoryError.Code
	}
	return ""
}
