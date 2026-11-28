package console

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	// ErrMalformedToken is returned for tokens that do not have two parts.
	ErrMalformedToken = errors.New("malformed token")
	// ErrBadSignature is returned when the HMAC does not match the payload.
	ErrBadSignature = errors.New("invalid token signature")
	// ErrTokenExpired is returned when the token's exp claim is in the past.
	ErrTokenExpired = errors.New("token expired")
)

// Claims is the signed identity context. The active tenant is carried inside
// the signature so clients cannot tamper with their tenant context.
type Claims struct {
	AdminID   string `json:"sub"`
	Username  string `json:"usr"`
	Role      Role   `json:"rol"`
	TenantID  string `json:"tid"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// TokenIssuer signs and verifies HMAC-SHA256 tokens.
type TokenIssuer struct {
	key []byte
	ttl time.Duration
	now func() time.Time
}

// NewTokenIssuer builds an issuer with the given signing secret and TTL.
func NewTokenIssuer(secret []byte, ttl time.Duration) *TokenIssuer {
	return &TokenIssuer{key: append([]byte(nil), secret...), ttl: ttl, now: time.Now}
}

// Issue signs a token for the admin's current tenant context.
func (i *TokenIssuer) Issue(admin Admin) (string, error) {
	now := i.now().UTC()
	claims := Claims{
		AdminID:   admin.ID,
		Username:  admin.Username,
		Role:      admin.Role,
		TenantID:  admin.TenantID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(i.ttl).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, i.key)
	mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, nil
}

// Parse verifies the signature and expiry and returns the claims. It never
// trusts tenant or role values without checking the signature first.
func (i *TokenIssuer) Parse(token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Claims{}, ErrMalformedToken
	}

	mac := hmac.New(sha256.New, i.key)
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expectedSig), []byte(parts[1])) != 1 {
		return Claims{}, ErrBadSignature
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrMalformedToken
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Claims{}, ErrMalformedToken
	}
	if i.now().UTC().Unix() >= claims.ExpiresAt {
		return Claims{}, ErrTokenExpired
	}
	return claims, nil
}
