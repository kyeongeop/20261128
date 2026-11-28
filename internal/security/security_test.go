package security

import (
	"strings"
	"testing"
)

func TestGenerateCodeFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]bool, 64)
	for i := 0; i < 64; i++ {
		code, err := GenerateCode()
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		groups := strings.Split(code, "-")
		if len(groups) != 4 {
			t.Fatalf("want 4 groups, got %q", code)
		}
		for _, g := range groups {
			if len(g) != 4 {
				t.Fatalf("group %q in %q is not 4 chars", g, code)
			}
			for _, ch := range g {
				if !strings.ContainsRune(codeAlphabet, ch) {
					t.Fatalf("code %q contains out-of-alphabet rune %q", code, ch)
				}
			}
		}
		if seen[code] {
			t.Fatalf("duplicate code generated: %s", code)
		}
		seen[code] = true
	}
}

func TestCanonicalizeCode(t *testing.T) {
	got := CanonicalizeCode(" ab3d k7qp m2wh x9fg ")
	want := "AB3D-K7QP-M2WH-X9FG"
	if got != want {
		t.Fatalf("CanonicalizeCode = %q, want %q", got, want)
	}
}

func TestPasswordHashRoundTrip(t *testing.T) {
	rec, err := HashPassword("s3cret-passphrase")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword(rec, "s3cret-passphrase")
	if err != nil || !ok {
		t.Fatalf("correct password rejected: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(rec, "wrong")
	if err != nil || ok {
		t.Fatalf("wrong password accepted: ok=%v err=%v", ok, err)
	}
}

func TestMasterKeyEncryptDecryptAndHMAC(t *testing.T) {
	var key MasterKey
	for i := range key {
		key[i] = byte(i)
	}
	sealed, err := key.Encrypt([]byte("recovery payload"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if sealed == "recovery payload" {
		t.Fatal("ciphertext must not equal plaintext")
	}
	opened, err := key.Decrypt(sealed)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(opened) != "recovery payload" {
		t.Fatalf("Decrypt = %q", opened)
	}
	if key.HashCode("ABCD-EFGH-JKLM-NPQR") == key.HashCode("WXYZ-2345-6789-ABCD") {
		t.Fatal("distinct codes must hash differently")
	}
	if key.HashCode("ABCD-EFGH-JKLM-NPQR") != key.HashCode("ABCD-EFGH-JKLM-NPQR") {
		t.Fatal("same code must hash deterministically")
	}
}
