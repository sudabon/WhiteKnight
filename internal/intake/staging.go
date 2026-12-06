// Package intake validates and stores untrusted project uploads.
package intake

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/config"
)

const (
	stagingName = ".staging"
	treeName    = "tree"
	zipName     = "upload.zip"
	openAPIName = "openapi.raw"
	dirMode     = 0o700
	fileMode    = 0o600
)

// Service manages the lifetime of a project upload.
type Service struct {
	config config.Intake
	blobs  blob.Store
	logger *slog.Logger
	slots  chan struct{}
	moveMu sync.Mutex
}

// New opens the configured source root and prepares its staging area.
func New(cfg config.Intake, blobs blob.Store, logger *slog.Logger) (*Service, error) {
	if cfg.SourcesDir == "" || cfg.MaxConcurrent <= 0 {
		return nil, errors.New("intake: missing sources directory or concurrency limit")
	}
	root, err := filepath.Abs(cfg.SourcesDir)
	if err != nil {
		return nil, fmt.Errorf("resolve source root: %w", err)
	}
	if err := os.MkdirAll(root, dirMode); err != nil {
		return nil, fmt.Errorf("create source root: %w", err)
	}
	if err := ensureStagingRoot(filepath.Join(root, stagingName)); err != nil {
		return nil, fmt.Errorf("prepare staging root: %w", err)
	}
	cfg.SourcesDir = root
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{config: cfg, blobs: blobs, logger: logger, slots: make(chan struct{}, cfg.MaxConcurrent)}, nil
}

func ensureStagingRoot(path string) error {
	err := mkdirPrivate(path)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("staging root must be a directory")
	}
	return os.Chmod(path, dirMode)
}

type staging struct{ dir string }

func newStaging(root string) (staging, error) {
	for {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return staging{}, err
		}
		dir := filepath.Join(root, stagingName, hex.EncodeToString(random[:]))
		if err := mkdirPrivate(dir); errors.Is(err, os.ErrExist) {
			continue
		} else if err != nil {
			return staging{}, err
		}
		return staging{dir: dir}, nil
	}
}

func (s staging) Cleanup() error { return os.RemoveAll(s.dir) }

func mkdirPrivate(path string) error {
	if err := os.Mkdir(path, dirMode); err != nil {
		return err
	}
	if err := os.Chmod(path, dirMode); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func createPrivate(path string) (*os.File, error) {
	// #nosec G304 -- Callers use fixed staging names or validated relative paths in a private tree.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, fileMode)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(fileMode); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}
