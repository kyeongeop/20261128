// Package idutil generates correlation identifiers using crypto/sha256 only.
package idutil

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"
)

var counter uint64

// New returns a prefix-scoped identifier such as "rel-1f2e3d4c5b6a7980".
func New(prefix string) string {
	n := atomic.AddUint64(&counter, 1)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d", time.Now().UnixNano(), n)))
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(sum[:8]))
}
