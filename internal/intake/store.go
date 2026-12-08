package intake

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/blob"
)

// Staged holds validated inputs and tracks which writes it owns until the
// enclosing project transaction commits or rolls back.
type Staged struct {
	prepared
	service  *Service
	finalDir string
	blobDir  string
	blobKeys []string
}

// Commit moves the tree and stores the originals before recording metadata in tx.
func (s *Staged) Commit(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.finalDir != "" {
		return errors.New("intake: staged inputs have already been moved")
	}
	dest := filepath.Join(s.service.config.SourcesDir, id.String())
	if err := s.service.moveTree(filepath.Join(s.stage.dir, treeName), dest); err != nil {
		return err
	}
	s.finalDir = dest
	s.blobDir = blobDirectory(id)
	zKey, aKey := s.blobDir+"/source.zip", s.blobDir+"/openapi."+s.format
	if err := s.putOriginal(ctx, zKey, zipName, s.zip); err != nil {
		return err
	}
	if err := s.putOriginal(ctx, aKey, openAPIName, s.openAPI); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO project_sources (
		project_id, source_blob_key, openapi_blob_key, source_sha256, openapi_sha256,
		source_size_bytes, openapi_size_bytes, source_file_count, source_extracted_bytes,
		openapi_format, openapi_version
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		id, zKey, aKey, s.zip.sha256[:], s.openAPI.sha256[:], s.zip.size, s.openAPI.size,
		s.fileCount, s.extractedBytes, s.format, s.version)
	if err != nil {
		return fmt.Errorf("record project sources: %w", err)
	}
	return nil
}

func (s *Service) moveTree(tree, destination string) error {
	s.moveMu.Lock()
	defer s.moveMu.Unlock()
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("intake: project source directory already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check project source directory: %w", err)
	}
	if err := os.Rename(tree, destination); err != nil {
		return fmt.Errorf("move project source tree: %w", err)
	}
	return nil
}

func (s *Staged) putOriginal(ctx context.Context, key, name string, upload original) error {
	file, err := os.Open(filepath.Join(s.stage.dir, name)) // #nosec G304 -- Fixed original name in private staging.
	if err != nil {
		return fmt.Errorf("open staged original: %w", err)
	}
	defer func() { _ = file.Close() }()
	// Include an attempted key in rollback if the write may have succeeded.
	s.blobKeys = append(s.blobKeys, key)
	info, err := s.service.blobs.Put(ctx, key, file)
	if errors.Is(err, blob.ErrExists) {
		s.blobKeys = s.blobKeys[:len(s.blobKeys)-1]
	}
	if err != nil {
		return fmt.Errorf("store original: %w", err)
	}
	if info.Size != upload.size || info.SHA256 != hex.EncodeToString(upload.sha256[:]) {
		return errors.New("intake: stored original differs from received upload")
	}
	return nil
}

// Abort undoes writes owned by this intake after a failed project transaction.
func (s *Staged) Abort(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	clean := s.service.deleteOriginals(ctx, s.blobDir, s.blobKeys)
	// Keep the directory as a recovery marker if BlobStore cleanup failed.
	if clean == nil && s.finalDir != "" {
		clean = os.RemoveAll(s.finalDir)
		if clean == nil {
			s.finalDir, s.blobDir, s.blobKeys = "", "", nil
		}
	}
	if err := errors.Join(clean, s.stage.Cleanup()); err != nil {
		s.service.logger.Error("source intake rollback cleanup failed")
	}
}

// Finalize releases staging after the enclosing transaction commits.
func (s *Staged) Finalize() {
	s.finalDir, s.blobDir, s.blobKeys = "", "", nil
	if err := s.stage.Cleanup(); err != nil {
		s.service.logger.Error("source intake staging cleanup failed")
	}
}

func blobDirectory(id uuid.UUID) string { return "projects/" + id.String() + "/intake" }

func (s *Service) deleteOriginals(ctx context.Context, dir string, keys []string) error {
	var errs []error
	for _, key := range keys {
		if err := s.blobs.Delete(ctx, key); err != nil && !errors.Is(err, blob.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	// LocalFS also leaves empty directories or, after an interrupted Put, a
	// temporary file. This prefix is exclusive to the failed project intake.
	if len(keys) != 0 {
		if local, ok := s.blobs.(interface {
			CleanupWriteDir(context.Context, string) error
		}); ok {
			errs = append(errs, local.CleanupWriteDir(ctx, dir))
		}
	}
	return errors.Join(errs...)
}
