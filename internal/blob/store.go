package blob

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
)

const maxKeyLength = 512

var segmentPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

var (
	// ErrInvalidKey is returned when a blob key violates the key format rules.
	ErrInvalidKey = errors.New("blob: invalid key")
	// ErrExists is returned when Put targets a key that already exists.
	ErrExists = errors.New("blob: key already exists")
	// ErrNotFound is returned when a blob key does not exist.
	ErrNotFound = errors.New("blob: key not found")
)

// Info describes a stored blob.
type Info struct {
	Size   int64
	SHA256 string
}

// Store persists immutable binary artifacts keyed by validated slash-separated paths.
type Store interface {
	Put(ctx context.Context, key string, r io.Reader) (Info, error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	Stat(ctx context.Context, key string) (Info, error)
	Delete(ctx context.Context, key string) error
}

// ValidateKey checks whether key obeys design D10 rules:
//   - slash-separated segments matching ^[a-z0-9][a-z0-9._-]*$
//   - total length 1..512
//   - no leading/trailing slash, no empty segments, no ".." or "."
func ValidateKey(key string) error {
	if key == "" || len(key) > maxKeyLength {
		return ErrInvalidKey
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return ErrInvalidKey
	}
	segments := strings.Split(key, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidKey
		}
		if !segmentPattern.MatchString(seg) {
			return ErrInvalidKey
		}
	}
	return nil
}
