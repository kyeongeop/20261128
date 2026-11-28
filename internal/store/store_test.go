package store

import (
	"path/filepath"
	"testing"
)

func TestPersistAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "data.json")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	err = st.Lock(func(d *Data) error {
		d.Users["carol"] = &User{Username: "carol", Admin: true}
		return nil
	})
	if err != nil {
		t.Fatalf("mutate: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	reopened.RLock(func(d *Data) {
		u := d.Users["carol"]
		if u == nil || !u.Admin {
			t.Fatalf("reloaded user = %+v", u)
		}
	})
}

func TestLockRollbackOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	boom := errSentinel("boom")
	err = st.Lock(func(d *Data) error {
		d.Users["temp"] = &User{Username: "temp"}
		return boom
	})
	if err != boom {
		t.Fatalf("want sentinel error, got %v", err)
	}
	st.RLock(func(d *Data) {
		if _, ok := d.Users["temp"]; ok {
			t.Fatal("rolled-back mutation must not be visible")
		}
	})
}

type errSentinel string

func (e errSentinel) Error() string { return string(e) }
