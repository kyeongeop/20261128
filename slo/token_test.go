package slo

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleClaims() LogoutClaims {
	return LogoutClaims{
		Issuer:    "https://idp.example.com",
		Audience:  "app-1",
		Subject:   "user-7",
		SessionID: "session-7",
		JWTID:     "evt-7",
		IssuedAt:  time.Unix(1_700_000_000, 0).Unix(),
	}
}

func TestSignAndVerifyToken(t *testing.T) {
	secret := []byte("super-secret-key")
	token, err := SignToken(sampleClaims(), secret)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	if len(strings.Split(token, ".")) != 3 {
		t.Fatalf("token must have three compact segments, got %q", token)
	}

	now := time.Unix(1_700_000_100, 0)
	claims, err := VerifyToken(token, secret, "app-1", now, time.Minute)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if claims.JWTID != "evt-7" || claims.SessionID != "session-7" || claims.Subject != "user-7" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestVerifyTokenRejectsTampering(t *testing.T) {
	secret := []byte("super-secret-key")
	token, _ := SignToken(sampleClaims(), secret)
	now := time.Unix(1_700_000_100, 0)

	if _, err := VerifyToken(token, []byte("wrong-secret"), "app-1", now, time.Minute); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature, got %v", err)
	}

	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + "." + strings.TrimRight(parts[2], "=") + "x"
	if _, err := VerifyToken(tampered, secret, "app-1", now, time.Minute); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered signature: expected ErrBadSignature, got %v", err)
	}
}

func TestVerifyTokenRejectsClaimsMismatch(t *testing.T) {
	secret := []byte("super-secret-key")
	token, _ := SignToken(sampleClaims(), secret)
	now := time.Unix(1_700_000_100, 0)

	if _, err := VerifyToken(token, secret, "other-app", now, time.Minute); !errors.Is(err, ErrBadAudience) {
		t.Fatalf("expected ErrBadAudience, got %v", err)
	}

	future := LogoutClaims{}
	future = sampleClaims()
	future.IssuedAt = now.Add(time.Hour).Unix()
	futureToken, _ := SignToken(future, secret)
	if _, err := VerifyToken(futureToken, secret, "app-1", now, time.Minute); !errors.Is(err, ErrIssuedInFuture) {
		t.Fatalf("expected ErrIssuedInFuture, got %v", err)
	}
}

func TestVerifyTokenRejectsMalformed(t *testing.T) {
	now := time.Unix(1_700_000_100, 0)
	cases := map[string]string{
		"empty":           "",
		"two segments":    "a.b",
		"garbage segment": "!!!.@@@.###",
	}
	for name, token := range cases {
		if _, err := VerifyToken(token, []byte("k"), "app-1", now, time.Minute); !errors.Is(err, ErrMalformedToken) {
			t.Fatalf("%s: expected ErrMalformedToken, got %v", name, err)
		}
	}
}
