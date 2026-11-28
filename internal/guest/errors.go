package guest

import "errors"

var (
	// ErrNotFound 表示邀请或会话不存在。
	ErrNotFound = errors.New("guest: resource not found")
	// ErrRevoked 表示邀请已被邀请人回收。
	ErrRevoked = errors.New("guest: invitation revoked")
	// ErrExpired 表示邀请已超过到期时间。
	ErrExpired = errors.New("guest: invitation expired")
	// ErrBadPassphrase 表示访客口令校验失败。
	ErrBadPassphrase = errors.New("guest: passphrase mismatch")
	// ErrDirectoryNotAllowed 表示访客访问了未授权路径。
	ErrDirectoryNotAllowed = errors.New("guest: directory not allowed")
	// ErrDirectoryMissing 表示授权目录已被移动或删除。
	ErrDirectoryMissing = errors.New("guest: authorized directory missing")
	// ErrInvalidInput 表示请求字段不合法。
	ErrInvalidInput = errors.New("guest: invalid input")
)
