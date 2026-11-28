package runtime

import (
	"crypto/sha256"
	"encoding/hex"
)

func fingerprintDER(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
