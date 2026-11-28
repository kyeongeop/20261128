package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Token-related errors surfaced to API clients.
var (
	ErrTokenMalformed = errors.New("token malformed")
	ErrTokenSignature = errors.New("token signature invalid")
	ErrTokenExpired   = errors.New("token expired")
	ErrTokenRevoked   = errors.New("token revoked")
)

// AccessClaims is the payload carried inside a signed access token.
type AccessClaims struct {
	SessionID string    `json:"sid"`
	UserID    string    `json:"uid"`
	DeviceID  string    `json:"did"`
	AppID     string    `json:"aid"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
}

// TokenIssuer signs and verifies access tokens with HMAC-SHA256.
type TokenIssuer struct {
	secret []byte
	ttl    time.Duration
}

func NewTokenIssuer(secret []byte, ttl time.Duration) *TokenIssuer {
	return &TokenIssuer{secret: secret, ttl: ttl}
}

// Issue creates a signed access token for the session.
func (t *TokenIssuer) Issue(sess Session, now time.Time) (string, error) {
	claims := AccessClaims{
		SessionID: sess.ID,
		UserID:    sess.UserID,
		DeviceID:  sess.DeviceID,
		AppID:     sess.AppID,
		IssuedAt:  now,
		ExpiresAt: now.Add(t.ttl),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := t.sign(body)
	return body + "." + sig, nil
}

// Verify checks the signature and expiry of an access token.
func (t *TokenIssuer) Verify(token string, now time.Time) (AccessClaims, error) {
	body, sig, ok := strings.Cut(token, ".")
	if !ok || body == "" || sig == "" {
		return AccessClaims{}, ErrTokenMalformed
	}
	expected := t.sign(body)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return AccessClaims{}, ErrTokenSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return AccessClaims{}, ErrTokenMalformed
	}
	var claims AccessClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return AccessClaims{}, ErrTokenMalformed
	}
	if now.After(claims.ExpiresAt) {
		return AccessClaims{}, ErrTokenExpired
	}
	return claims, nil
}

func (t *TokenIssuer) sign(body string) string {
	mac := hmac.New(sha256.New, t.secret)
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// NewRefreshToken generates a random refresh token and its stored hash.
func NewRefreshToken() (token string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate refresh token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(buf)
	return token, HashRefreshToken(token), nil
}

// HashRefreshToken returns the SHA-256 hex digest stored server-side.
func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewID returns a random hex identifier with the given prefix.
func NewID(prefix string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}
