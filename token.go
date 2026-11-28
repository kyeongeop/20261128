package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Purpose describes what a preview token may be used for. Every token is
// bound to exactly one purpose so that a preview token can never be replayed
// against the thumbnail endpoint and vice versa.
type Purpose string

const (
	PurposePreview   Purpose = "preview"
	PurposeThumbnail Purpose = "thumbnail"
)

var (
	ErrMalformedToken  = errors.New("malformed preview token")
	ErrInvalidToken    = errors.New("token signature is invalid")
	ErrExpiredToken    = errors.New("preview token has expired")
	ErrPurposeMismatch = errors.New("token purpose does not match the endpoint")
)

// Claims is the signed payload of a one-time preview token. It binds the
// preview to a concrete file version, user and purpose.
type Claims struct {
	ID        string  `json:"jti"`
	FileName  string  `json:"file_name"`
	Version   int     `json:"version"`
	User      string  `json:"user"`
	Purpose   Purpose `json:"purpose"`
	IssuedAt  int64   `json:"iat"`
	ExpiresAt int64   `json:"exp"`
}

// ValidAt checks the time-based and binding constraints of the claims.
func (c Claims) ValidAt(now time.Time, want Purpose) error {
	if c.FileName == "" || c.Version <= 0 || c.User == "" || c.ID == "" {
		return ErrMalformedToken
	}
	switch c.Purpose {
	case PurposePreview, PurposeThumbnail:
	default:
		return ErrMalformedToken
	}
	if now.Unix() >= c.ExpiresAt {
		return ErrExpiredToken
	}
	if c.ExpiresAt <= c.IssuedAt {
		return ErrMalformedToken
	}
	if c.Purpose != want {
		return ErrPurposeMismatch
	}
	return nil
}

// Signer produces and verifies compact, HMAC-SHA256 signed token strings of
// the form base64url(jsonClaims) + "." + base64url(hmac).
type Signer struct {
	secret []byte
}

func NewSigner(secret []byte) (*Signer, error) {
	if len(secret) < 32 {
		return nil, errors.New("signing secret must be at least 32 bytes")
	}
	return &Signer{secret: secret}, nil
}

func (s *Signer) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(payload)
	return mac.Sum(nil)
}

// Encode serializes the claims and signs them.
func (s *Signer) Encode(claims Claims) (string, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode claims: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(s.sign([]byte(payload)))
	return payload + "." + sig, nil
}

// Decode verifies the signature and parses the claims. It does not check
// expiry or single-use state; the Store owns those concerns.
func (s *Signer) Decode(token string) (Claims, error) {
	var claims Claims
	dot := -1
	for i := len(token) - 1; i >= 0; i-- {
		if token[i] == '.' {
			dot = i
			break
		}
	}
	if dot <= 0 || dot == len(token)-1 {
		return claims, ErrMalformedToken
	}
	payload, sigText := token[:dot], token[dot+1:]
	gotSig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return claims, ErrMalformedToken
	}
	wantSig := s.sign([]byte(payload))
	if subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return claims, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return claims, ErrMalformedToken
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return claims, ErrMalformedToken
	}
	return claims, nil
}

// newTokenID returns a 128-bit random, URL-safe identifier. Every issued
// token gets its own ID so batch thumbnail requests never collide.
func newTokenID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
