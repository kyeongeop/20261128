package main

import (
	"strings"
	"testing"
	"time"
)

func testSigner(t *testing.T) *Signer {
	t.Helper()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	signer, err := NewSigner(secret)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer
}

func sampleClaims() Claims {
	now := time.Unix(1_700_000_000, 0)
	return Claims{
		ID:        "jti-1",
		FileName:  "report.pdf",
		Version:   3,
		User:      "alice@example.com",
		Purpose:   PurposePreview,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Minute).Unix(),
	}
}

func TestSignerRoundTrip(t *testing.T) {
	signer := testSigner(t)
	want := sampleClaims()
	token, err := signer.Encode(want)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !strings.Contains(token, ".") {
		t.Fatalf("token missing payload/signature separator: %q", token)
	}
	got, err := signer.Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got != want {
		t.Fatalf("claims mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestSignerRejectsTamperedToken(t *testing.T) {
	signer := testSigner(t)
	token, err := signer.Encode(sampleClaims())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	tampered := token[:len(token)-1]
	if token[len(token)-1] == 'A' {
		tampered += "B"
	} else {
		tampered += "A"
	}
	if _, err := signer.Decode(tampered); err != ErrInvalidToken {
		t.Fatalf("tampered signature: got %v, want ErrInvalidToken", err)
	}

	if _, err := NewSigner(make([]byte, 31)); err == nil {
		t.Fatal("expected error for short secret")
	}

	otherSecret := make([]byte, 32)
	otherSecret[0] = 99
	otherSigner, _ := NewSigner(otherSecret)
	if _, err := otherSigner.Decode(token); err != ErrInvalidToken {
		t.Fatalf("foreign secret: got %v, want ErrInvalidToken", err)
	}
}

func TestSignerRejectsMalformed(t *testing.T) {
	signer := testSigner(t)
	for _, bad := range []string{"", "nodot", ".", "abc.", ".abc", "###.###"} {
		if _, err := signer.Decode(bad); err != ErrMalformedToken {
			t.Fatalf("Decode(%q): got %v, want ErrMalformedToken", bad, err)
		}
	}
}

func TestClaimsValidation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	claims := sampleClaims()

	if err := claims.ValidAt(now, PurposePreview); err != nil {
		t.Fatalf("valid claims rejected: %v", err)
	}

	if err := claims.ValidAt(now, PurposeThumbnail); err != ErrPurposeMismatch {
		t.Fatalf("purpose check: got %v, want ErrPurposeMismatch", err)
	}

	expired := claims
	expired.ExpiresAt = now.Add(-time.Second).Unix()
	if err := expired.ValidAt(now, PurposePreview); err != ErrExpiredToken {
		t.Fatalf("expiry check: got %v, want ErrExpiredToken", err)
	}

	for _, mutate := range []func(*Claims){
		func(c *Claims) { c.ID = "" },
		func(c *Claims) { c.FileName = "" },
		func(c *Claims) { c.Version = 0 },
		func(c *Claims) { c.User = "" },
		func(c *Claims) { c.Purpose = "bogus" },
		func(c *Claims) {
			c.IssuedAt = now.Add(time.Hour).Unix()
			c.ExpiresAt = c.IssuedAt
		},
	} {
		bad := claims
		mutate(&bad)
		if err := bad.ValidAt(now, PurposePreview); err != ErrMalformedToken {
			t.Fatalf("malformed claims %+v: got %v", bad, err)
		}
	}
}

func TestNewTokenIDUniqueAndURLSafe(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id, err := newTokenID()
		if err != nil {
			t.Fatalf("newTokenID: %v", err)
		}
		if seen[id] {
			t.Fatalf("duplicate token id %q", id)
		}
		if strings.ContainsAny(id, "/+=") {
			t.Fatalf("token id is not URL-safe: %q", id)
		}
		seen[id] = true
	}
}
