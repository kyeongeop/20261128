package gateway

import (
	"crypto/x509/pkix"
	"errors"
	"sync"
	"testing"
)

func TestStore_RevokeIsIdempotent(t *testing.T) {
	store := NewStore()
	subject := pkix.Name{CommonName: "svc-a", Organization: []string{"acme"}}

	first, existed, err := store.Revoke("1001", subject, []Purpose{PurposeClientAuth}, "key rotation")
	if err != nil {
		t.Fatalf("first revoke: %v", err)
	}
	if existed {
		t.Fatal("first revoke must report existed=false")
	}
	if store.Len() != 1 {
		t.Fatalf("len = %d, want 1", store.Len())
	}

	second, existedAgain, err := store.Revoke("1001", subject, []Purpose{PurposeServerAuth}, "different reason")
	if err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if !existedAgain {
		t.Fatal("repeated revoke must report existed=true")
	}
	if !first.RevokedAt.Equal(second.RevokedAt) {
		t.Fatalf("timestamp changed on repeated revoke: %s -> %s", first.RevokedAt, second.RevokedAt)
	}
	if second.Reason != "key rotation" {
		t.Fatalf("reason mutated on repeated revoke: %q", second.Reason)
	}
	if len(second.Purposes) != 1 || second.Purposes[0] != PurposeClientAuth {
		t.Fatalf("purposes mutated on repeated revoke: %v", second.Purposes)
	}
	if store.Len() != 1 {
		t.Fatalf("len = %d, repeated revoke must not add records", store.Len())
	}
}

func TestStore_UnknownSerialCannotDeleteOthers(t *testing.T) {
	store := NewStore()
	subjectA := pkix.Name{CommonName: "svc-a"}
	subjectB := pkix.Name{CommonName: "svc-b"}

	if _, _, err := store.Revoke("aaaa", subjectA, []Purpose{PurposeAny}, ""); err != nil {
		t.Fatalf("revoke aaaa: %v", err)
	}
	if _, _, err := store.Revoke("bbbb", subjectB, []Purpose{PurposeAny}, ""); err != nil {
		t.Fatalf("revoke bbbb: %v", err)
	}

	_, err := store.Unrevoke("cccc")
	if !errors.Is(err, ErrUnknownSerial) {
		t.Fatalf("unrevoke unknown serial error = %v, want ErrUnknownSerial", err)
	}
	if store.Len() != 2 {
		t.Fatalf("len = %d, unknown serial must not remove any record", store.Len())
	}
	if _, ok := store.Get("aaaa"); !ok {
		t.Fatal("record aaaa was deleted by an unknown-serial unrevoke")
	}
	if _, ok := store.Get("bbbb"); !ok {
		t.Fatal("record bbbb was deleted by an unknown-serial unrevoke")
	}

	if _, err := store.Unrevoke("aaaa"); err != nil {
		t.Fatalf("unrevoke aaaa: %v", err)
	}
	if _, err := store.Unrevoke("aaaa"); !errors.Is(err, ErrUnknownSerial) {
		t.Fatalf("double unrevoke error = %v, want ErrUnknownSerial", err)
	}
	if _, ok := store.Get("bbbb"); !ok {
		t.Fatal("record bbbb must survive unrevoke of aaaa")
	}
}

func TestStore_IsRevokedSubjectAndPurpose(t *testing.T) {
	store := NewStore()
	subject := pkix.Name{CommonName: "svc-a", Organization: []string{"acme"}}

	if _, _, err := store.Revoke("2002", subject, []Purpose{PurposeClientAuth}, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	if !store.IsRevoked("2002", subject, PurposeClientAuth) {
		t.Fatal("clientAuth revocation must match clientAuth purpose")
	}
	if store.IsRevoked("2002", subject, PurposeServerAuth) {
		t.Fatal("clientAuth revocation must not match serverAuth purpose")
	}
	if store.IsRevoked("2002", pkix.Name{CommonName: "impostor"}, PurposeClientAuth) {
		t.Fatal("revocation must not match a certificate with a different subject")
	}
	if store.IsRevoked("9999", subject, PurposeClientAuth) {
		t.Fatal("unknown serial must not be revoked")
	}

	// PurposeAny matches every purpose in both directions.
	if _, _, err := store.Revoke("3003", subject, []Purpose{PurposeAny}, ""); err != nil {
		t.Fatalf("revoke any: %v", err)
	}
	for _, p := range []Purpose{PurposeAny, PurposeClientAuth, PurposeServerAuth, PurposeCodeSigning} {
		if !store.IsRevoked("3003", subject, p) {
			t.Fatalf("any-purpose revocation must match %s", p)
		}
	}
}

func TestStore_RevokeValidation(t *testing.T) {
	store := NewStore()
	subject := pkix.Name{CommonName: "svc-a"}

	if _, _, err := store.Revoke("", subject, nil, ""); !errors.Is(err, ErrEmptySerial) {
		t.Fatalf("empty serial error = %v, want ErrEmptySerial", err)
	}
	if _, _, err := store.Revoke("x", subject, []Purpose{Purpose("bogus")}, ""); !errors.Is(err, ErrUnknownPurpose) {
		t.Fatalf("bogus purpose error = %v, want ErrUnknownPurpose", err)
	}
	if store.Len() != 0 {
		t.Fatalf("failed revocations must not persist anything, len = %d", store.Len())
	}
}

func TestStore_SnapshotIsolation(t *testing.T) {
	store := NewStore()
	subject := pkix.Name{CommonName: "svc-a"}
	if _, _, err := store.Revoke("1", subject, []Purpose{PurposeClientAuth}, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	snapshot := store.Snapshot()
	snapshot[0].Purposes[0] = PurposeServerAuth

	again, ok := store.Get("1")
	if !ok {
		t.Fatal("record disappeared")
	}
	if again.Purposes[0] != PurposeClientAuth {
		t.Fatal("mutating a snapshot leaked into the store")
	}
}

func TestStore_ConcurrentRevokesStayIdempotent(t *testing.T) {
	store := NewStore()
	subject := pkix.Name{CommonName: "svc-a"}

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = store.Revoke("hot", subject, []Purpose{PurposeAny}, "")
		}()
	}
	wg.Wait()

	if store.Len() != 1 {
		t.Fatalf("len after concurrent revokes = %d, want 1", store.Len())
	}

	// Concurrent unrevoke of an unknown serial must never remove "hot".
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = store.Unrevoke("cold")
		}()
	}
	wg.Wait()
	if store.Len() != 1 {
		t.Fatalf("len after concurrent unknown unrevokes = %d, want 1", store.Len())
	}
}
