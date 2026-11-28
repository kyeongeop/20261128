package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

const pbkdf2Iterations = 600_000
const saltLen = 16
const keyLen = sha256.Size

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA256 per RFC 8018. It is implemented
// directly on top of crypto/hmac and crypto/sha256 so the code base is not
// coupled to the signature change of crypto/pbkdf2 between Go 1.24 and later
// releases.
func pbkdf2SHA256(password string, salt []byte, iterations int) []byte {
	prf := hmac.New(sha256.New, []byte(password))
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	derived := make([]byte, 0, blocks*hashLen)

	var blockIndex [4]byte
	for block := 1; block <= blocks; block++ {
		blockIndex[0] = byte(block >> 24)
		blockIndex[1] = byte(block >> 16)
		blockIndex[2] = byte(block >> 8)
		blockIndex[3] = byte(block)

		prf.Reset()
		prf.Write(salt)
		prf.Write(blockIndex[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)

		for iter := 1; iter < iterations; iter++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for i := range t {
				t[i] ^= u[i]
			}
		}
		derived = append(derived, t...)
	}
	return derived[:keyLen]
}

// NewPassword salts and stretches a password with PBKDF2-HMAC-SHA256.
func NewPassword(password string) (salt, hash []byte, err error) {
	salt = make([]byte, saltLen)
	if _, err = rand.Read(salt); err != nil {
		return nil, nil, err
	}
	hash = pbkdf2SHA256(password, salt, pbkdf2Iterations)
	return salt, hash, nil
}

// VerifyPassword checks a password against the stored salt/hash in constant time.
func VerifyPassword(password string, salt, expected []byte) (bool, error) {
	if len(salt) == 0 || len(expected) == 0 {
		return false, errors.New("stored credential is missing")
	}
	actual := pbkdf2SHA256(password, salt, pbkdf2Iterations)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}
