package console

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	salt, hash, err := NewPassword("s3cret-password")
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	ok, err := VerifyPassword("s3cret-password", salt, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword correct = %v, %v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", salt, hash)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong = %v, %v", ok, err)
	}

	otherSalt, otherHash, err := NewPassword("s3cret-password")
	if err != nil {
		t.Fatalf("second NewPassword: %v", err)
	}
	if string(otherSalt) == string(salt) || string(otherHash) == string(hash) {
		t.Fatal("salts and hashes must be randomized per call")
	}
}

func TestTokenIssueParseAndTamperRejection(t *testing.T) {
	base := time.Now()
	issuer := NewTokenIssuer([]byte("secret-key"), time.Hour)
	issuer.now = func() time.Time { return base }

	admin := Admin{ID: "admin-a", Username: "acme.admin", Role: RoleTenantAdmin, TenantID: "tenant-a", Enabled: true}
	token, err := issuer.Issue(admin)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	claims, err := issuer.Parse(token)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if claims.AdminID != admin.ID || claims.TenantID != "tenant-a" || claims.Role != RoleTenantAdmin {
		t.Fatalf("claims = %+v", claims)
	}

	// A different secret must reject the signature.
	other := NewTokenIssuer([]byte("other-secret"), time.Hour)
	other.now = func() time.Time { return base }
	if _, err = other.Parse(token); err != ErrBadSignature {
		t.Fatalf("foreign secret err = %v, want ErrBadSignature", err)
	}

	// Tampering with either part invalidates the token.
	parts := strings.Split(token, ".")
	mutated := parts[0] + "." + parts[1] + "x"
	if _, err = issuer.Parse(mutated); err != ErrBadSignature {
		t.Fatalf("tampered signature err = %v, want ErrBadSignature", err)
	}
	if _, err = issuer.Parse("not-a-token"); err != ErrMalformedToken {
		t.Fatalf("malformed err = %v, want ErrMalformedToken", err)
	}

	// Expiry is enforced using the issuer clock.
	expired := NewTokenIssuer([]byte("secret-key"), time.Hour)
	expired.now = func() time.Time { return base.Add(2 * time.Hour) }
	if _, err = expired.Parse(token); err != ErrTokenExpired {
		t.Fatalf("expired err = %v, want ErrTokenExpired", err)
	}
}
