package intake

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound indicates that a project has no registered source inputs.
var ErrNotFound = errors.New("intake: source not found")

// Source describes the validated inputs associated with one project.
type Source struct {
	ProjectID      string
	Dir            string // Absolute path. Callers treat contents as read-only.
	FileCount      int
	ExtractedBytes int64
	SourceSHA256   [32]byte
	OpenAPIFormat  string
	OpenAPIVersion string
	OpenAPISHA256  [32]byte
}

// Sources provides read-only project-scoped access to validated inputs.
type Sources interface {
	Get(ctx context.Context, projectID string) (Source, error)
	OpenOpenAPI(ctx context.Context, projectID string) (io.ReadCloser, error)
	OpenSourceZip(ctx context.Context, projectID string) (io.ReadCloser, error)
}

type sources struct {
	service *Service
	pool    *pgxpool.Pool
}

// Sources returns the read-only input repository backed by pool.
func (s *Service) Sources(pool *pgxpool.Pool) Sources { return &sources{service: s, pool: pool} }

type sourceRecord struct {
	source         Source
	zipKey, apiKey string
}

func (s *sources) lookup(ctx context.Context, projectID string) (sourceRecord, error) {
	id, err := uuid.Parse(projectID)
	if err != nil {
		return sourceRecord{}, ErrNotFound
	}
	var rec sourceRecord
	var zipSHA, apiSHA []byte
	err = s.pool.QueryRow(ctx, `SELECT source_blob_key, openapi_blob_key, source_sha256, openapi_sha256,
		source_file_count, source_extracted_bytes, openapi_format, openapi_version
		FROM project_sources WHERE project_id = $1`, id).Scan(
		&rec.zipKey, &rec.apiKey, &zipSHA, &apiSHA, &rec.source.FileCount, &rec.source.ExtractedBytes,
		&rec.source.OpenAPIFormat, &rec.source.OpenAPIVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return sourceRecord{}, ErrNotFound
	}
	if err != nil {
		return sourceRecord{}, fmt.Errorf("read project sources: %w", err)
	}
	rec.source.ProjectID = id.String()
	rec.source.Dir = filepath.Join(s.service.config.SourcesDir, rec.source.ProjectID)
	copy(rec.source.SourceSHA256[:], zipSHA)
	copy(rec.source.OpenAPISHA256[:], apiSHA)
	return rec, nil
}

func (s *sources) Get(ctx context.Context, projectID string) (Source, error) {
	rec, err := s.lookup(ctx, projectID)
	return rec.source, err
}

func (s *sources) OpenOpenAPI(ctx context.Context, projectID string) (io.ReadCloser, error) {
	rec, err := s.lookup(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return s.service.blobs.Open(ctx, rec.apiKey)
}

func (s *sources) OpenSourceZip(ctx context.Context, projectID string) (io.ReadCloser, error) {
	rec, err := s.lookup(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return s.service.blobs.Open(ctx, rec.zipKey)
}
