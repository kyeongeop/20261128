package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Share 描述一条文件分享链接。ExpiredAt 为零值表示永久有效。
type Share struct {
	ID        string    `json:"id"`
	FileID    string    `json:"fileId"`
	Creator   string    `json:"creator"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"` // 零值 = 永久
	Revoked   bool      `json:"revoked"`
}

// ttlOptions 是允许的有效期档位。
var ttlOptions = map[string]time.Duration{
	"1h": time.Hour,
	"1d": 24 * time.Hour,
	"7d": 7 * 24 * time.Hour,
}

// ErrInvalidTTL 表示请求的有效期档位不受支持。
var ErrInvalidTTL = errors.New("invalid ttl: want one of 1h, 1d, 7d, or empty for permanent")

// newShare 依据当前时间构造一条分享记录；now 由调用方注入以便测试。
func newShare(fileID, creator, ttl string, now time.Time) (Share, error) {
	s := Share{
		ID:        newID(),
		FileID:    fileID,
		Creator:   creator,
		CreatedAt: now.UTC(),
	}
	if ttl == "" || ttl == "permanent" {
		return s, nil
	}
	d, ok := ttlOptions[ttl]
	if !ok {
		return Share{}, ErrInvalidTTL
	}
	s.ExpiresAt = s.CreatedAt.Add(d)
	return s, nil
}

// Expired 报告在 now 时刻链接是否已过期。永久链接永不过期。
func (s Share) Expired(now time.Time) bool {
	return !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt)
}

// Live 报告链接当前是否可用（未撤销且未过期）。
func (s Share) Live(now time.Time) bool {
	return !s.Revoked && !s.Expired(now)
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("rand.Read: %v", err))
	}
	return hex.EncodeToString(b[:])
}
