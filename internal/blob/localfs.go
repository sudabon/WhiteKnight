package blob

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
)

const (
	dirPerm  os.FileMode = 0o700
	filePerm os.FileMode = 0o600
)

// LocalFS is a Store implementation backed by a local filesystem root opened via os.Root.
type LocalFS struct {
	root *os.Root
	mu   sync.Mutex
}

// NewLocalFS ensures rootDir exists with mode 0700 and opens it with os.OpenRoot.
func NewLocalFS(rootDir string) (*LocalFS, error) {
	if rootDir == "" {
		return nil, errors.New("blob: root directory is required")
	}
	if err := os.MkdirAll(rootDir, dirPerm); err != nil {
		return nil, fmt.Errorf("blob: create root directory: %w", err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("blob: open root directory: %w", err)
	}
	return &LocalFS{root: root}, nil
}

// Close closes the underlying os.Root handle.
func (s *LocalFS) Close() error {
	if s.root == nil {
		return nil
	}
	return s.root.Close()
}

// Put streams r into a temporary file in the target directory, computes its SHA-256,
// fsyncs it, and atomically renames it into place. Existing keys return ErrExists.
func (s *LocalFS) Put(ctx context.Context, key string, r io.Reader) (Info, error) {
	if err := ValidateKey(key); err != nil {
		return Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}

	if _, err := s.root.Stat(key); err == nil {
		return Info{}, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return Info{}, fmt.Errorf("blob: stat key: %w", err)
	}

	dir := path.Dir(key)
	tmpName := ".tmp-" + randomTokenHex(12)
	tmpPath := path.Join(dir, tmpName)
	f, err := s.createWriteFile(dir, tmpPath)
	if err != nil {
		return Info{}, err
	}

	cleanupTmp := func() {
		_ = s.root.Remove(tmpPath)
	}

	hasher := sha256.New()
	written, copyErr := copyWithContext(ctx, io.MultiWriter(f, hasher), r)
	if copyErr != nil {
		_ = f.Close()
		cleanupTmp()
		return Info{}, fmt.Errorf("blob: write temp file: %w", copyErr)
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanupTmp()
		return Info{}, fmt.Errorf("blob: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanupTmp()
		return Info{}, fmt.Errorf("blob: close temp file: %w", err)
	}

	// Atomically verify non-existence and rename under mutex to prevent overwrite races.
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.root.Stat(key); err == nil {
		cleanupTmp()
		return Info{}, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		cleanupTmp()
		return Info{}, fmt.Errorf("blob: stat before rename: %w", err)
	}

	if err := s.root.Rename(tmpPath, key); err != nil {
		cleanupTmp()
		return Info{}, fmt.Errorf("blob: rename temp file: %w", err)
	}

	return Info{
		Size:   written,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

func (s *LocalFS) createWriteFile(dir, tmpPath string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir != "." {
		if err := s.root.MkdirAll(dir, dirPerm); err != nil {
			return nil, fmt.Errorf("blob: create parent directories: %w", err)
		}
	}
	f, err := s.root.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, filePerm)
	if err != nil {
		return nil, fmt.Errorf("blob: create temp file: %w", err)
	}
	return f, nil
}

// Open opens the blob at key for reading.
func (s *LocalFS) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	f, err := s.root.Open(key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blob: open key: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("blob: stat opened file: %w", err)
	}
	if fi.IsDir() {
		_ = f.Close()
		return nil, ErrNotFound
	}
	return f, nil
}

// Stat returns the size and SHA-256 digest of the blob stored at key.
func (s *LocalFS) Stat(ctx context.Context, key string) (Info, error) {
	rc, err := s.Open(ctx, key)
	if err != nil {
		return Info{}, err
	}
	defer func() {
		_ = rc.Close()
	}()

	hasher := sha256.New()
	n, err := copyWithContext(ctx, hasher, rc)
	if err != nil {
		return Info{}, fmt.Errorf("blob: hash key: %w", err)
	}
	return Info{
		Size:   n,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// Delete removes the blob stored at key.
func (s *LocalFS) Delete(ctx context.Context, key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := s.root.Remove(key); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("blob: delete key: %w", err)
	}
	return nil
}

// CleanupWriteDir removes interrupted Put files in an exclusively owned prefix
// and prunes its empty parent directories. The caller must exclude active writes
// to the prefix. Existing blobs are preserved.
func (s *LocalFS) CleanupWriteDir(ctx context.Context, prefix string) error {
	if err := ValidateKey(prefix); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := fs.ReadDir(s.root.FS(), prefix)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("blob: read write directory: %w", err)
	}
	for _, entry := range entries {
		value, ok := strings.CutPrefix(entry.Name(), ".tmp-")
		if !ok || len(value) != 24 || !entry.Type().IsRegular() {
			continue
		}
		if _, err := hex.DecodeString(value); err != nil {
			continue
		}
		if err := s.root.Remove(path.Join(prefix, entry.Name())); err != nil {
			return fmt.Errorf("blob: remove interrupted write: %w", err)
		}
	}
	for dir := prefix; dir != "."; dir = path.Dir(dir) {
		err := s.root.Remove(dir)
		if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
			break
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("blob: prune empty write directory: %w", err)
		}
	}
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if wErr != nil {
				return total, wErr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}

func randomTokenHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("blob: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}
