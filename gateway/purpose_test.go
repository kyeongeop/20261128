package gateway

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestPurpose_JSONRoundTrip(t *testing.T) {
	msg := BackendMessage{
		Type:     "revoke",
		Serial:   "1",
		Purposes: []Purpose{PurposeClientAuth, PurposeAny},
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded BackendMessage
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded.Purposes) != 2 ||
		decoded.Purposes[0] != PurposeClientAuth ||
		decoded.Purposes[1] != PurposeAny {
		t.Fatalf("purpose round trip mismatch: %v", decoded.Purposes)
	}

	var bad BackendMessage
	if err := json.Unmarshal([]byte(`{"type":"revoke","serial":"1","purposes":["nonsense"]}`), &bad); !errors.Is(err, ErrUnknownPurpose) {
		t.Fatalf("unknown purpose unmarshal = %v, want ErrUnknownPurpose", err)
	}
}
