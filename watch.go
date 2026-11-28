package main

import (
	"context"
	"crypto/sha256"
	"log"
	"os"
	"time"
)

// Watch polls the cert and key files every interval and reloads the pair
// whenever their content changes. Reload failures are logged and the
// previous valid certificate keeps serving; the same broken content is not
// retried until the files change again.
func (r *Reloader) Watch(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.checkOnce()
		}
	}
}

func (r *Reloader) checkOnce() {
	certPEM, certErr := os.ReadFile(r.certPath)
	keyPEM, keyErr := os.ReadFile(r.keyPath)
	if certErr != nil || keyErr != nil {
		// Files may be mid-replace; keep current state and retry next tick.
		return
	}
	certSum := sha256.Sum256(certPEM)
	keySum := sha256.Sum256(keyPEM)

	r.mu.Lock()
	if r.hasSums && r.lastCert == certSum && r.lastKey == keySum {
		r.mu.Unlock()
		return
	}
	r.lastCert, r.lastKey, r.hasSums = certSum, keySum, true
	r.mu.Unlock()

	if err := r.loadPair(certPEM, keyPEM); err != nil {
		log.Printf("tlsrelay: reload rejected, keeping previous certificate: %v", err)
		return
	}
	leaf := r.Current().Leaf
	log.Printf("tlsrelay: certificate reloaded (serial=%s, expires=%s)",
		leaf.SerialNumber, leaf.NotAfter.Format(time.RFC3339))
}
