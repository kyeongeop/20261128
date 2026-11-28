package registration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"local-tls-gateway/internal/pki"
)

func TestInvitationRegistrationBindsServiceAndPurpose(t *testing.T) {
	authority, manager := testManager(t)
	invitation, err := manager.CreateInvitation(InvitationRequest{
		Service:        "payments",
		Purpose:        "deployment",
		ValidFor:       time.Hour,
		CertificateTTL: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateInvitation() error = %v", err)
	}
	if invitation.Token == "" {
		t.Fatal("CreateInvitation() did not return a token")
	}

	request, key := signedRegistration(t, manager, invitation.Token)
	bundle, err := manager.Register(request)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	cert := parseCertificate(t, bundle.CertificatePEM)
	if got, ok := pki.ServiceFromCertificate(cert); !ok || got != "payments" {
		t.Fatalf("certificate service = %q, %v; want payments, true", got, ok)
	}
	if got, ok := pki.PurposeFromCertificate(cert); !ok || got != "deployment" {
		t.Fatalf("certificate purpose = %q, %v; want deployment, true", got, ok)
	}
	if !pki.CertificateAllowsService(cert, "payments") {
		t.Fatal("issued certificate does not allow the invited service")
	}
	if pki.CertificateAllowsService(cert, "billing") {
		t.Fatal("issued certificate unexpectedly allows another service")
	}
	if !cert.NotAfter.Equal(bundle.NotAfter) {
		t.Fatalf("certificate NotAfter = %v, bundle = %v", cert.NotAfter, bundle.NotAfter)
	}
	if cert.NotAfter.After(invitation.ExpiresAt) {
		t.Fatalf("certificate NotAfter %v exceeds invitation expiry %v", cert.NotAfter, invitation.ExpiresAt)
	}

	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate())
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("issued certificate did not verify: %v", err)
	}

	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(key.Public()) {
		t.Fatal("certificate public key does not match the client key")
	}
}

func TestInvitationCannotBeUsedTwice(t *testing.T) {
	_, manager := testManager(t)
	invitation, err := manager.CreateInvitation(InvitationRequest{
		Service:  "search",
		Purpose:  "client",
		ValidFor: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := signedRegistration(t, manager, invitation.Token)
	if _, err := manager.Register(request); err != nil {
		t.Fatalf("first Register() error = %v", err)
	}
	if _, err := manager.Register(request); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("second Register() error = %v; want ErrInvitationUsed", err)
	}
	if _, err := manager.CreateChallenge(invitation.Token); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("CreateChallenge() after use error = %v; want ErrInvitationUsed", err)
	}
}

func TestExpiredInvitationCannotIssueCertificate(t *testing.T) {
	now := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	var clock atomic.Int64
	clock.Store(now.Unix())
	authority, err := pki.NewAuthority("test-ca")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(authority, WithClock(func() time.Time {
		return time.Unix(clock.Load(), 0).UTC()
	}))
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := manager.CreateInvitation(InvitationRequest{
		Service:  "search",
		Purpose:  "client",
		ValidFor: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.Add(int64(2 * time.Minute / time.Second))
	if _, err := manager.CreateChallenge(invitation.Token); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("CreateChallenge() error = %v; want ErrInvitationExpired", err)
	}
}

func TestBadSignatureDoesNotConsumeInvitation(t *testing.T) {
	_, manager := testManager(t)
	invitation, err := manager.CreateInvitation(InvitationRequest{
		Service:  "search",
		Purpose:  "client",
		ValidFor: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	challenge, err := manager.CreateChallenge(invitation.Token)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	csr, err := CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	otherKey := newKey(t)
	wrongSignature, err := SignChallenge(otherKey, challenge)
	if err != nil {
		t.Fatal(err)
	}
	_, err = manager.Register(RegistrationRequest{
		Token:       invitation.Token,
		ChallengeID: challenge.ID,
		CSR:         csr,
		Signature:   wrongSignature,
	})
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Register() error = %v; want ErrInvalidSignature", err)
	}

	signature, err := SignChallenge(key, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Register(RegistrationRequest{
		Token:       invitation.Token,
		ChallengeID: challenge.ID,
		CSR:         csr,
		Signature:   signature,
	}); err != nil {
		t.Fatalf("Register() after failed signature error = %v", err)
	}
}

func TestConcurrentRegistrationIssuesOnlyOneCertificate(t *testing.T) {
	_, manager := testManager(t)
	invitation, err := manager.CreateInvitation(InvitationRequest{
		Service:  "search",
		Purpose:  "client",
		ValidFor: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := signedRegistration(t, manager, invitation.Token)

	var successes atomic.Int32
	var failures atomic.Int32
	var wait sync.WaitGroup
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := manager.Register(request); err == nil {
				successes.Add(1)
			} else if errors.Is(err, ErrInvitationUsed) {
				failures.Add(1)
			} else {
				t.Errorf("Register() error = %v; want ErrInvitationUsed", err)
			}
		}()
	}
	wait.Wait()
	if successes.Load() != 1 || failures.Load() != 7 {
		t.Fatalf("successes = %d, used failures = %d; want 1 and 7", successes.Load(), failures.Load())
	}
}

func testManager(t *testing.T) (*pki.Authority, *Manager) {
	t.Helper()
	authority, err := pki.NewAuthority("test-ca")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(authority)
	if err != nil {
		t.Fatal(err)
	}
	return authority, manager
}

func signedRegistration(t *testing.T, manager *Manager, token string) (RegistrationRequest, *ecdsa.PrivateKey) {
	t.Helper()
	challenge, err := manager.CreateChallenge(token)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	csr, err := CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignChallenge(key, challenge)
	if err != nil {
		t.Fatal(err)
	}
	return RegistrationRequest{
		Token:       token,
		ChallengeID: challenge.ID,
		CSR:         csr,
		Signature:   signature,
	}, key
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func parseCertificate(t *testing.T, certificatePEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		t.Fatal("decode certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
