package registration

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
)

const challengeDomain = "local-tls-client-registration/v1"

// ChallengeMessage returns the domain-separated message that the client signs.
func ChallengeMessage(challengeID string, nonce []byte) []byte {
	var message bytes.Buffer
	message.WriteString(challengeDomain)
	message.WriteByte(0)
	message.WriteString(challengeID)
	message.WriteByte(0)
	message.Write(nonce)
	return message.Bytes()
}

// SignChallenge signs a challenge using signer, which must also be used to
// create the CSR.
func SignChallenge(signer crypto.Signer, challenge Challenge) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("signer is required")
	}
	message := ChallengeMessage(challenge.ID, challenge.Nonce)
	if _, ok := signer.Public().(ed25519.PublicKey); ok {
		return signer.Sign(rand.Reader, message, crypto.Hash(0))
	}
	digest := sha256.Sum256(message)
	return signer.Sign(rand.Reader, digest[:], crypto.SHA256)
}

// CreateCSR creates a CSR containing only the client's public key. Service and
// purpose identity are assigned by the server from the invitation.
func CreateCSR(signer crypto.Signer) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("signer is required")
	}
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "client-registration"},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	return der, nil
}

func verifyChallengeSignature(publicKey any, challengeID string, nonce, signature []byte) error {
	message := ChallengeMessage(challengeID, nonce)
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(message)
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(message)
		if !ecdsa.VerifyASN1(key, digest[:], signature) {
			return fmt.Errorf("%w: ECDSA verification failed", ErrInvalidSignature)
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(key, message, signature) {
			return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
		}
	default:
		return fmt.Errorf("%w: unsupported public key type %T", ErrInvalidCSR, publicKey)
	}
	return nil
}
