package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func testKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func TestEnvelope_RoundTrip(t *testing.T) {
	prov, err := NewStaticKeyProvider(map[string][]byte{"k1": testKey(1)}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env := NewEnvelope(prov)

	for _, tc := range []struct {
		name      string
		plaintext []byte
		aad       []byte
	}{
		{"normal", []byte("sensitive secret payload"), []byte("audit:proj-123")},
		{"empty_plaintext", []byte{}, []byte("ctx")},
		{"empty_aad", []byte("hello"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := env.Seal(tc.plaintext, tc.aad)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			got, err := env.Open(ct, tc.aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("plaintext mismatch: got %q, want %q", got, tc.plaintext)
			}
		})
	}
}

func TestEnvelope_TamperDetected(t *testing.T) {
	prov, err := NewStaticKeyProvider(map[string][]byte{"k1": testKey(10)}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env := NewEnvelope(prov)

	aad := []byte("audit:123")
	ct, err := env.Seal([]byte("secret evidence body"), aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Flipping a bit at every single byte position (header, DEK nonce, wrapped DEK, body nonce, body+tag) must fail.
	for i := range ct {
		corrupted := append([]byte(nil), ct...)
		corrupted[i] ^= 0x01
		if _, err := env.Open(corrupted, aad); err == nil {
			t.Fatalf("Open succeeded after flipping bit at byte index %d (total len %d)", i, len(ct))
		}
	}
}

func TestEnvelope_AADMismatch(t *testing.T) {
	prov, err := NewStaticKeyProvider(map[string][]byte{"k1": testKey(20)}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env := NewEnvelope(prov)

	ct, err := env.Seal([]byte("top secret"), []byte("audit:project-a"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := env.Open(ct, []byte("audit:project-b")); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("Open with mismatched AAD: err = %v, want ErrAuthFailed", err)
	}
}

func TestEnvelope_UnknownKeyID(t *testing.T) {
	prov1, err := NewStaticKeyProvider(map[string][]byte{"k1": testKey(30)}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env1 := NewEnvelope(prov1)

	ct, err := env1.Seal([]byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	prov2, err := NewStaticKeyProvider(map[string][]byte{"k2": testKey(40)}, "k2")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env2 := NewEnvelope(prov2)

	if _, err := env2.Open(ct, []byte("aad")); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Open with unknown key ID: err = %v, want ErrUnknownKeyID", err)
	}
}

func TestEnvelope_RotationDecryptsOldKey(t *testing.T) {
	k1 := testKey(50)
	k2 := testKey(60)

	oldProv, err := NewStaticKeyProvider(map[string][]byte{"k1": k1}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider(old): %v", err)
	}
	oldEnv := NewEnvelope(oldProv)

	aad := []byte("secret:auth-1")
	plaintext := []byte("bearer-token-value")
	oldCT, err := oldEnv.Seal(plaintext, aad)
	if err != nil {
		t.Fatalf("old Seal: %v", err)
	}

	// Rotate active key to k2 while keeping k1 available for decryption.
	rotProv, err := NewStaticKeyProvider(map[string][]byte{"k1": k1, "k2": k2}, "k2")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider(rotated): %v", err)
	}
	rotEnv := NewEnvelope(rotProv)

	gotOld, err := rotEnv.Open(oldCT, aad)
	if err != nil {
		t.Fatalf("rotated Open(oldCT): %v", err)
	}
	if !bytes.Equal(gotOld, plaintext) {
		t.Fatalf("decrypted old plaintext = %q, want %q", gotOld, plaintext)
	}

	// New ciphertexts use k2 and round-trip cleanly.
	newCT, err := rotEnv.Seal(plaintext, aad)
	if err != nil {
		t.Fatalf("rotated Seal: %v", err)
	}
	if gotKeyID := string(newCT[2 : 2+int(newCT[1])]); gotKeyID != "k2" {
		t.Errorf("new ciphertext keyID = %q, want k2", gotKeyID)
	}
	gotNew, err := rotEnv.Open(newCT, aad)
	if err != nil {
		t.Fatalf("rotated Open(newCT): %v", err)
	}
	if !bytes.Equal(gotNew, plaintext) {
		t.Fatalf("decrypted new plaintext = %q, want %q", gotNew, plaintext)
	}
}

func TestEnvelope_NonceUnique(t *testing.T) {
	prov, err := NewStaticKeyProvider(map[string][]byte{"k1": testKey(70)}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	env := NewEnvelope(prov)

	ct1, err := env.Seal([]byte("identical"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal 1: %v", err)
	}
	ct2, err := env.Seal([]byte("identical"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal 2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("encrypting identical plaintext produced identical ciphertexts")
	}
}

func TestEnvelopeKeyID(t *testing.T) {
	prov, err := NewStaticKeyProvider(map[string][]byte{"k-audit": testKey(3)}, "k-audit")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	ct, err := NewEnvelope(prov).Seal([]byte("payload"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := EnvelopeKeyID(ct)
	if err != nil || got != "k-audit" {
		t.Fatalf("EnvelopeKeyID = %q, %v; want k-audit", got, err)
	}
	for _, bad := range [][]byte{nil, {0x01}, {0x02, 0x01, 'k'}, {0x01, 0x00}, {0x01, 0x05, 'k'}} {
		if _, err := EnvelopeKeyID(bad); !errors.Is(err, ErrInvalidCiphertext) {
			t.Fatalf("EnvelopeKeyID(%v) error = %v, want ErrInvalidCiphertext", bad, err)
		}
	}
}
