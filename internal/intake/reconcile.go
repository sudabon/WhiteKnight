package intake

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Reconcile removes artifacts left by interrupted intakes. Call it after
// migrations and before starting workers or accepting requests.
func (s *Service) Reconcile(ctx context.Context, pool *pgxpool.Pool) error {
	root := s.config.SourcesDir
	stageRoot := filepath.Join(root, stagingName)
	staged, err := os.ReadDir(stageRoot)
	if err != nil {
		return fmt.Errorf("list intake staging: %w", err)
	}
	for _, entry := range staged {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if removeErr := os.RemoveAll(filepath.Join(stageRoot, entry.Name())); removeErr != nil {
			return fmt.Errorf("remove abandoned intake staging: %w", removeErr)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("list source directories: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id, err := uuid.Parse(entry.Name())
		if err != nil || id.String() != entry.Name() {
			continue
		}
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, id).Scan(&exists); err != nil {
			return fmt.Errorf("check staged project: %w", err)
		}
		if exists {
			continue
		}
		prefix := blobDirectory(id)
		if err := s.deleteOriginals(ctx, prefix, []string{prefix + "/source.zip", prefix + "/openapi.yaml", prefix + "/openapi.json"}); err != nil {
			return fmt.Errorf("remove orphaned project originals: %w", err)
		}
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return fmt.Errorf("remove orphaned source directory: %w", err)
		}
	}
	return s.reportMissingSources(ctx, pool)
}

func (s *Service) reportMissingSources(ctx context.Context, pool *pgxpool.Pool) error {
	rows, err := pool.Query(ctx, `SELECT project_id FROM project_sources`)
	if err != nil {
		return fmt.Errorf("list registered project sources: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("read registered project ID: %w", err)
		}
		info, err := os.Lstat(filepath.Join(s.config.SourcesDir, id.String()))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check registered source directory: %w", err)
		}
		if info == nil || !info.IsDir() {
			s.logger.Error("registered project source directory missing", "project_id", id.String())
		}
	}
	return rows.Err()
}
