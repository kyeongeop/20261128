package gateway

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"sync"
	"time"
)

// Sentinel errors. Callers can use errors.Is to distinguish the cases without
// matching on message text.
var (
	// ErrUnknownSerial is returned when an operation targets a serial number
	// that has never been revoked. No state is mutated in that case, so the
	// status of every other certificate is guaranteed untouched.
	ErrUnknownSerial = errors.New("gateway: unknown certificate serial number")
	// ErrUnknownPurpose is returned when a revocation purpose cannot be
	// mapped to a certificate extended key usage.
	ErrUnknownPurpose = errors.New("gateway: unknown certificate purpose")
	// ErrEmptySerial is returned when a revocation is requested without a
	// serial number.
	ErrEmptySerial = errors.New("gateway: certificate serial number is required")
)

// Revocation is one durable revocation record. Records are keyed by serial
// number and carry the subject and purpose supplied at revocation time so the
// gateway can confirm a presented certificate matches before rejecting it.
type Revocation struct {
	Serial    string
	Subject   pkix.Name
	Purposes  []Purpose
	Reason    string
	RevokedAt time.Time
}

// matchesPurpose reports whether the revocation applies to the requested
// purpose. PurposeAny on either side always matches.
func (r Revocation) matchesPurpose(p Purpose) bool {
	for _, revoked := range r.Purposes {
		if revoked == PurposeAny || p == PurposeAny || revoked == p {
			return true
		}
	}
	return false
}

// subjectEqual compares two distinguished names by their DER-encoded RDN
// sequence so that differences in the convenience fields (for example
// multi-valued names) cannot produce a false negative.
func subjectEqual(a, b pkix.Name) bool {
	ra, errA := asn1.Marshal(a.ToRDNSequence())
	rb, errB := asn1.Marshal(b.ToRDNSequence())
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ra, rb)
}

// clone returns a copy that shares no mutable slice with the store.
func (r Revocation) clone() Revocation {
	purposes := make([]Purpose, len(r.Purposes))
	copy(purposes, r.Purposes)
	return Revocation{
		Serial:    r.Serial,
		Subject:   r.Subject,
		Purposes:  purposes,
		Reason:    r.Reason,
		RevokedAt: r.RevokedAt,
	}
}

// clock lets tests pin revocation timestamps.
type clock func() time.Time

// Store is an in-memory, concurrency-safe certificate revocation list. It
// deliberately keeps everything in process memory: the gateway has no
// external database dependency.
type Store struct {
	mu      sync.RWMutex
	records map[string]Revocation
	now     clock
}

// NewStore builds an empty revocation store.
func NewStore() *Store {
	return &Store{
		records: make(map[string]Revocation),
		now:     time.Now,
	}
}

// Revoke adds or refreshes the revocation for serial. It is idempotent:
// revoking the same serial again returns the existing record without error
// and never deletes or alters the records of unrelated serials. The boolean
// result reports whether a record already existed, decided under the store
// lock so concurrent callers cannot both observe a "first" revocation.
func (s *Store) Revoke(serial string, subject pkix.Name, purposes []Purpose, reason string) (Revocation, bool, error) {
	if serial == "" {
		return Revocation{}, false, ErrEmptySerial
	}
	if len(purposes) == 0 {
		purposes = []Purpose{PurposeAny}
	}
	for _, p := range purposes {
		if _, ok := ekuByPurpose[p]; !ok {
			return Revocation{}, false, ErrUnknownPurpose
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.records[serial]; ok {
		// Idempotent path: keep the original timestamp, return the stored
		// record as-is. Subsequent revocation attempts change nothing.
		return existing.clone(), true, nil
	}

	record := Revocation{
		Serial:    serial,
		Subject:   subject,
		Purposes:  append([]Purpose(nil), purposes...),
		Reason:    reason,
		RevokedAt: s.now().UTC(),
	}
	s.records[serial] = record
	return record.clone(), false, nil
}

// IsRevoked reports whether serial is currently revoked for the given
// subject/purpose pair. The subject must equal the subject stored at
// revocation time, and the purpose must be covered by the revoked purposes.
func (s *Store) IsRevoked(serial string, subject pkix.Name, purpose Purpose) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.records[serial]
	if !ok {
		return false
	}
	if !subjectEqual(record.Subject, subject) {
		return false
	}
	return record.matchesPurpose(purpose)
}

// Get returns the revocation record for serial.
func (s *Store) Get(serial string) (Revocation, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.records[serial]
	return record.clone(), ok
}

// Unrevoke removes the revocation for serial and returns the removed record.
// It returns ErrUnknownSerial (and touches nothing) when the serial is not
// currently revoked, which is what guarantees an unknown serial can never
// delete another certificate's state: lookup and deletion happen under the
// same lock via an exact-key map entry.
func (s *Store) Unrevoke(serial string) (Revocation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[serial]
	if !ok {
		return Revocation{}, ErrUnknownSerial
	}
	delete(s.records, serial)
	return record.clone(), nil
}

// Snapshot returns a point-in-time copy of every revocation record.
func (s *Store) Snapshot() []Revocation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Revocation, 0, len(s.records))
	for _, record := range s.records {
		out = append(out, record.clone())
	}
	return out
}

// Len returns the number of currently revoked serial numbers.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}
