// Package security contains the cryptographic primitives used by the
// recovery-code console. Everything here relies on the Go standard library.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// PBKDF2 parameters for user-password verification.
const (
	pbkdf2Iterations = 600_000
	pbkdf2SaltLen    = 16
	pbkdf2KeyLen     = 32
)

// codeAlphabet excludes ambiguous characters (0/O, 1/I/L) so that recovery
// codes are easy to transcribe from a printed sheet.
const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// PasswordRecord is the on-disk representation of a user password.
type PasswordRecord struct {
	SaltHex    string `json:"salt_hex"`
	HashHex    string `json:"hash_hex"`
	Iterations int    `json:"iterations"`
}

// HashPassword derives a PBKDF2-HMAC-SHA256 hash from a fresh random salt.
func HashPassword(password string) (PasswordRecord, error) {
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return PasswordRecord{}, err
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return PasswordRecord{}, err
	}
	return PasswordRecord{
		SaltHex:    hex.EncodeToString(salt),
		HashHex:    hex.EncodeToString(dk),
		Iterations: pbkdf2Iterations,
	}, nil
}

// VerifyPassword reports whether password matches the stored record.
func VerifyPassword(rec PasswordRecord, password string) (bool, error) {
	salt, err := hex.DecodeString(rec.SaltHex)
	if err != nil {
		return false, err
	}
	want, err := hex.DecodeString(rec.HashHex)
	if err != nil {
		return false, err
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rec.Iterations, len(want))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

var codeAlphabetLen = big.NewInt(int64(len(codeAlphabet)))

// GenerateCode returns a cryptographically random recovery code formatted as
// four groups of four characters, e.g. "AB3D-K7QP-M2WH-X9FG".
func GenerateCode() (string, error) {
	const groups, perGroup = 4, 4
	var b strings.Builder
	b.Grow(groups * (perGroup + 1))
	for g := 0; g < groups; g++ {
		if g > 0 {
			b.WriteByte('-')
		}
		for i := 0; i < perGroup; i++ {
			n, err := rand.Int(rand.Reader, codeAlphabetLen)
			if err != nil {
				return "", err
			}
			b.WriteByte(codeAlphabet[n.Int64()])
		}
	}
	return b.String(), nil
}

// CanonicalizeCode upper-cases a user-entered code and strips spaces and
// hyphens, then restores the canonical grouped form.
func CanonicalizeCode(input string) string {
	cleaned := strings.NewReplacer("-", "", " ", "", "\t", "").Replace(strings.ToUpper(strings.TrimSpace(input)))
	if len(cleaned) != 16 {
		return cleaned
	}
	var b strings.Builder
	for i := 0; i < 16; i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(cleaned[i : i+4])
	}
	return b.String()
}

// MasterKey is the process-wide secret. It derives independent sub-keys for
// HMAC hashing and AES-GCM encryption so the two uses never share a key.
type MasterKey [32]byte

// LoadOrCreateMasterKey reads a hex-encoded key from keyPath, creating a new
// random key (written with 0600 permissions) when the file does not exist.
// If keyEnv is set and non-empty it takes precedence over the file.
func LoadOrCreateMasterKey(keyEnv, keyPath string) (MasterKey, error) {
	var key MasterKey
	if raw := os.Getenv(keyEnv); raw != "" {
		b, err := hex.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(b) != len(key) {
			return key, fmt.Errorf("%s must be 32 bytes of hex", keyEnv)
		}
		copy(key[:], b)
		return key, nil
	}
	b, err := os.ReadFile(keyPath)
	if err == nil {
		decoded, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(decoded) != len(key) {
			return key, fmt.Errorf("master key file %s is invalid", keyPath)
		}
		copy(key[:], decoded)
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return key, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return key, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key[:])+"\n"), 0o600); err != nil {
		return key, err
	}
	return key, nil
}

func (k MasterKey) derive(domain []byte, size int) []byte {
	mac := hmac.New(sha256.New, k[:])
	mac.Write(domain)
	out := mac.Sum(nil)
	if size <= len(out) {
		return out[:size]
	}
	buf := make([]byte, 0, size)
	buf = append(buf, out...)
	for len(buf) < size {
		mac = hmac.New(sha256.New, k[:])
		mac.Write(domain)
		mac.Write(buf)
		buf = append(buf, mac.Sum(nil)...)
	}
	return buf[:size]
}

// HashCode returns the hex HMAC-SHA256 of a recovery code. HMAC with the
// master pepper means an attacker who steals only the data file cannot run an
// offline dictionary attack against the codes.
func (k MasterKey) HashCode(code string) string {
	mac := hmac.New(sha256.New, k.derive([]byte("recovery-code-hmac-v1"), sha256.Size))
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// EqualHash compares a code hash without leaking via timing.
func EqualHash(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// Encrypt seals plaintext with AES-256-GCM using a key derived from the
// master key. The output is base64(nonce || ciphertext).
func (k MasterKey) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(k.derive([]byte("recovery-code-aes-v1"), 32))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt reverses Encrypt.
func (k MasterKey) Decrypt(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k.derive([]byte("recovery-code-aes-v1"), 32))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, sealed := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, sealed, nil)
}

// RandomToken returns a URL-safe random session token.
func RandomToken(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewHMAC is retained for potential request-signing uses; it returns a fresh
// HMAC hasher backed by sha256.
func NewHMAC(key []byte) hash.Hash {
	return hmac.New(sha256.New, key)
}
