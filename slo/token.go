package slo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

const tokenAlg = "HS256"
const tokenTyp = "slo-jwt"

type LogoutClaims struct {
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	Subject   string `json:"sub"`
	SessionID string `json:"sid"`
	JWTID     string `json:"jti"`
	IssuedAt  int64  `json:"iat"`
}

type tokenHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func SignToken(claims LogoutClaims, secret []byte) (string, error) {
	header, err := json.Marshal(tokenHeader{Algorithm: tokenAlg, Type: tokenTyp})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := encodeSegment(header) + "." + encodeSegment(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	signature := encodeSegment(mac.Sum(nil))
	return signingInput + "." + signature, nil
}

func VerifyToken(token string, secret []byte, expectedAudience string, now time.Time, leeway time.Duration) (LogoutClaims, error) {
	var claims LogoutClaims

	parts := splitSegments(token)
	if len(parts) != 3 {
		return claims, ErrMalformedToken
	}
	headerBytes, err := decodeSegment(parts[0])
	if err != nil {
		return claims, ErrMalformedToken
	}
	var header tokenHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return claims, ErrMalformedToken
	}
	if header.Algorithm != tokenAlg {
		return claims, ErrUnsupportedAlg
	}

	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	expectedSig := encodeSegment(mac.Sum(nil))
	if !hmac.Equal([]byte(expectedSig), []byte(parts[2])) {
		return claims, ErrBadSignature
	}

	payload, err := decodeSegment(parts[1])
	if err != nil {
		return claims, ErrMalformedToken
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, ErrMalformedToken
	}
	if claims.Audience != expectedAudience {
		return claims, ErrBadAudience
	}
	issuedAt := time.Unix(claims.IssuedAt, 0)
	if issuedAt.After(now.Add(leeway)) {
		return claims, ErrIssuedInFuture
	}
	if claims.JWTID == "" || claims.SessionID == "" {
		return claims, ErrMalformedToken
	}
	return claims, nil
}

func splitSegments(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

func encodeSegment(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeSegment(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
