package repository

import "errors"

type ErrorCode string

const (
	CodeInvalidName     ErrorCode = "invalid_name"
	CodeInvalidVersion  ErrorCode = "invalid_version"
	CodeInvalidArchive  ErrorCode = "invalid_archive"
	CodeArchiveTooLarge ErrorCode = "archive_too_large"
	CodeInvalidMetadata ErrorCode = "invalid_provenance"
	CodeAlreadyExists   ErrorCode = "already_exists"
	CodeNotFound        ErrorCode = "not_found"
	CodeNotStable       ErrorCode = "not_in_stable_channel"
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
