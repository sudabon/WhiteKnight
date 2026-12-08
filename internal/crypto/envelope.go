package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	envelopeVersion byte = 0x01
	dekSizeBytes         = 32
	kekSizeBytes         = 32
	nonceSizeBytes       = 12
	gcmTagSizeBytes      = 16
	wrappedDEKSize       = dekSizeBytes + gcmTagSizeBytes
	maxKeyIDLen          = 255
)

var (
	// ErrInvalidCiphertext indicates a malformed or tampered envelope ciphertext.
	ErrInvalidCiphertext = errors.New("crypto: invalid ciphertext")
	// ErrUnknownKeyID indicates the envelope references a KEK ID not known to the KeyProvider.
	ErrUnknownKeyID = errors.New("crypto: unknown key id")
	// ErrAuthFailed indicates GCM authentication failed (tampered payload or AAD mismatch).
	ErrAuthFailed = errors.New("crypto: authentication failed")
)

// KeyProvider supplies 32-byte Key Encryption Keys (KEKs) by key ID.
// Abstracted as an interface so KMS-backed providers can replace env-based keys later.
type KeyProvider interface {
	ActiveKEK() (keyID string, key []byte, err error)
	KEK(keyID string) ([]byte, error)
}

// StaticKeyProvider is an in-memory KeyProvider populated from configuration (WK_KEKS / WK_ACTIVE_KEK_ID).
type StaticKeyProvider struct {
	activeID string
	keys     map[string][]byte
}

// NewStaticKeyProvider validates and constructs a StaticKeyProvider from a map of key IDs to 32-byte keys.
func NewStaticKeyProvider(keys map[string][]byte, activeID string) (*StaticKeyProvider, error) {
	if len(keys) == 0 {
		return nil, errors.New("crypto: at least one KEK is required")
	}
	if activeID == "" {
		return nil, errors.New("crypto: active key ID is required")
	}
	copied := make(map[string][]byte, len(keys))
	for id, k := range keys {
		if id == "" || len(id) > maxKeyIDLen {
			return nil, fmt.Errorf("crypto: invalid key ID length for %q", id)
		}
		if len(k) != kekSizeBytes {
			return nil, fmt.Errorf("crypto: KEK %q must be %d bytes", id, kekSizeBytes)
		}
		buf := make([]byte, kekSizeBytes)
		copy(buf, k)
		copied[id] = buf
	}
	if _, ok := copied[activeID]; !ok {
		return nil, fmt.Errorf("crypto: active key ID %q not found", activeID)
	}
	return &StaticKeyProvider{
		activeID: activeID,
		keys:     copied,
	}, nil
}

// ActiveKEK returns the currently active key ID and a copy of its 32-byte key.
func (p *StaticKeyProvider) ActiveKEK() (string, []byte, error) {
	k, ok := p.keys[p.activeID]
	if !ok {
		return "", nil, ErrUnknownKeyID
	}
	out := make([]byte, len(k))
	copy(out, k)
	return p.activeID, out, nil
}

// KEK returns a copy of the 32-byte key for keyID.
func (p *StaticKeyProvider) KEK(keyID string) ([]byte, error) {
	k, ok := p.keys[keyID]
	if !ok {
		return nil, ErrUnknownKeyID
	}
	out := make([]byte, len(k))
	copy(out, k)
	return out, nil
}

// Envelope implements AES-256-GCM envelope encryption using per-record random DEKs
// wrapped by KEKs from a KeyProvider.
type Envelope struct {
	provider KeyProvider
}

// NewEnvelope creates an Envelope using provider.
func NewEnvelope(provider KeyProvider) *Envelope {
	return &Envelope{provider: provider}
}

// Seal encrypts plaintext with a fresh random 256-bit DEK and wraps the DEK
// with the active KEK. Both layers bind the envelope header and caller aad.
//
// Format:
//
//	0x01 | uint8(len(keyID)) | keyID | dekNonce(12) | wrappedDEK(48) | bodyNonce(12) | bodyCiphertext+tag
func (e *Envelope) Seal(plaintext, aad []byte) ([]byte, error) {
	if e == nil || e.provider == nil {
		return nil, errors.New("crypto: nil key provider")
	}

	keyID, kek, err := e.provider.ActiveKEK()
	if err != nil {
		return nil, err
	}
	if keyID == "" || len(keyID) > maxKeyIDLen {
		return nil, errors.New("crypto: active key ID has invalid length")
	}

	dek := make([]byte, dekSizeBytes)
	if _, err = io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("crypto: generate DEK: %w", err)
	}
	defer clear(dek)
	defer clear(kek)

	dekNonce := make([]byte, nonceSizeBytes)
	if _, err = io.ReadFull(rand.Reader, dekNonce); err != nil {
		return nil, fmt.Errorf("crypto: generate DEK nonce: %w", err)
	}

	bodyNonce := make([]byte, nonceSizeBytes)
	if _, err = io.ReadFull(rand.Reader, bodyNonce); err != nil {
		return nil, fmt.Errorf("crypto: generate body nonce: %w", err)
	}

	header := make([]byte, 2+len(keyID))
	header[0] = envelopeVersion
	header[1] = byte(len(keyID)) //nolint:gosec // len(keyID) is validated to be 1..255 above
	copy(header[2:], keyID)

	combinedAAD := buildCombinedAAD(header, aad)

	kekGCM, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	wrappedDEK := kekGCM.Seal(nil, dekNonce, dek, combinedAAD)

	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	bodyCiphertext := dekGCM.Seal(nil, bodyNonce, plaintext, combinedAAD)

	out := make([]byte, 0, len(header)+nonceSizeBytes+len(wrappedDEK)+nonceSizeBytes+len(bodyCiphertext))
	out = append(out, header...)
	out = append(out, dekNonce...)
	out = append(out, wrappedDEK...)
	out = append(out, bodyNonce...)
	out = append(out, bodyCiphertext...)
	return out, nil
}

// Open authenticates and decrypts ciphertext produced by Seal using the KEK
// identified in the envelope header and the caller-supplied aad.
func (e *Envelope) Open(ciphertext, aad []byte) ([]byte, error) {
	if e == nil || e.provider == nil {
		return nil, errors.New("crypto: nil key provider")
	}
	if len(ciphertext) < 2 {
		return nil, ErrInvalidCiphertext
	}
	if ciphertext[0] != envelopeVersion {
		return nil, ErrInvalidCiphertext
	}

	keyIDLen := int(ciphertext[1])
	if keyIDLen == 0 {
		return nil, ErrInvalidCiphertext
	}

	headerLen := 2 + keyIDLen
	minLen := headerLen + nonceSizeBytes + wrappedDEKSize + nonceSizeBytes + gcmTagSizeBytes
	if len(ciphertext) < minLen {
		return nil, ErrInvalidCiphertext
	}

	header := ciphertext[:headerLen]
	keyID := string(header[2:])

	offset := headerLen
	dekNonce := ciphertext[offset : offset+nonceSizeBytes]
	offset += nonceSizeBytes
	wrappedDEK := ciphertext[offset : offset+wrappedDEKSize]
	offset += wrappedDEKSize
	bodyNonce := ciphertext[offset : offset+nonceSizeBytes]
	offset += nonceSizeBytes
	bodyCiphertext := ciphertext[offset:]

	kek, err := e.provider.KEK(keyID)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	combinedAAD := buildCombinedAAD(header, aad)

	kekGCM, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := kekGCM.Open(nil, dekNonce, wrappedDEK, combinedAAD)
	if err != nil {
		return nil, ErrAuthFailed
	}
	defer clear(dek)
	if len(dek) != dekSizeBytes {
		return nil, ErrInvalidCiphertext
	}

	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	plaintext, err := dekGCM.Open(nil, bodyNonce, bodyCiphertext, combinedAAD)
	if err != nil {
		return nil, ErrAuthFailed
	}
	return plaintext, nil
}

// EnvelopeKeyID returns the KEK ID recorded in the header of an envelope produced by Seal.
// It only parses the header and does not authenticate the ciphertext.
func EnvelopeKeyID(ciphertext []byte) (string, error) {
	if len(ciphertext) < 2 || ciphertext[0] != envelopeVersion {
		return "", ErrInvalidCiphertext
	}
	keyIDLen := int(ciphertext[1])
	if keyIDLen == 0 || len(ciphertext) < 2+keyIDLen {
		return "", ErrInvalidCiphertext
	}
	return string(ciphertext[2 : 2+keyIDLen]), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: init GCM: %w", err)
	}
	return gcm, nil
}

func buildCombinedAAD(header, aad []byte) []byte {
	combined := make([]byte, 0, len(header)+len(aad))
	combined = append(combined, header...)
	combined = append(combined, aad...)
	return combined
}
