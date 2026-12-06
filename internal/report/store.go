package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/crypto"
)

var (
	// ErrReportNotFound indicates no matching report generation or format artifact exists.
	ErrReportNotFound = errors.New("report: not found")
	// ErrArtifactCorrupted indicates ciphertext decryption or plaintext SHA-256 verification failed.
	ErrArtifactCorrupted = errors.New("report: artifact integrity check failed")
)

// GenerationRecord holds the immutable metadata of one persisted report generation.
type GenerationRecord struct {
	ProjectID     uuid.UUID
	Generation    int
	ReportID      uuid.UUID
	GeneratedAt   time.Time
	GeneratedBy   string
	SchemaVersion string
	Counts        Counts
}

// ArtifactRecord holds the immutable metadata of one persisted format artifact.
type ArtifactRecord struct {
	ReportID  uuid.UUID
	Format    Format
	BlobKey   string
	SizeBytes int64
	SHA256    []byte
}

// RetrievedArtifact holds a decrypted, integrity-verified report payload and its metadata.
type RetrievedArtifact struct {
	ProjectID  uuid.UUID
	Generation int
	ReportID   uuid.UUID
	Format     Format
	Content    []byte
	SHA256     []byte
}

// Store persists immutable report generation metadata in PostgreSQL and
// envelope-encrypted report bodies in blob.Store.
type Store struct {
	pool     *pgxpool.Pool
	blobs    blob.Store
	envelope *crypto.Envelope
}

// NewStore constructs a Store.
func NewStore(pool *pgxpool.Pool, blobs blob.Store, envelope *crypto.Envelope) *Store {
	return &Store{
		pool:     pool,
		blobs:    blobs,
		envelope: envelope,
	}
}

// ReportAAD constructs the AES-GCM associated data binding ciphertext to its
// project, report generation ID, and output format.
func ReportAAD(projectID, reportID uuid.UUID, format Format) []byte {
	return fmt.Appendf(nil, "report:v1|%s|%s|%s", projectID.String(), reportID.String(), string(format))
}

// ReportBlobKey constructs the BlobStore key for one report format artifact.
func ReportBlobKey(projectID, reportID uuid.UUID, format Format) string {
	return fmt.Sprintf("reports/%s/%s/report.%s", projectID.String(), reportID.String(), format.Ext())
}

// NextGeneration returns max(generation)+1 for projectID (1 when none exist).
func (s *Store) NextGeneration(ctx context.Context, projectID uuid.UUID) (int, error) {
	var maxGen int
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(MAX(generation), 0)
		FROM report_generations
		WHERE project_id = $1`, projectID,
	).Scan(&maxGen); err != nil {
		return 0, fmt.Errorf("report: query next generation: %w", err)
	}
	return maxGen + 1, nil
}

// PutArtifact encrypts plaintext with crypto.Envelope.Seal using ReportAAD and
// stores the ciphertext in blob.Store, returning the artifact metadata record.
func (s *Store) PutArtifact(ctx context.Context, projectID, reportID uuid.UUID, format Format, plaintext []byte) (ArtifactRecord, error) {
	sum := sha256.Sum256(plaintext)
	aad := ReportAAD(projectID, reportID, format)
	ciphertext, err := s.envelope.Seal(plaintext, aad)
	if err != nil {
		return ArtifactRecord{}, fmt.Errorf("report: encrypt %s artifact: %w", format, err)
	}

	key := ReportBlobKey(projectID, reportID, format)
	if _, err := s.blobs.Put(ctx, key, bytes.NewReader(ciphertext)); err != nil {
		return ArtifactRecord{}, fmt.Errorf("report: put %s blob: %w", format, err)
	}

	return ArtifactRecord{
		ReportID:  reportID,
		Format:    format,
		BlobKey:   key,
		SizeBytes: int64(len(plaintext)),
		SHA256:    sum[:],
	}, nil
}

// DeleteBlob removes an uncommitted blob during rollback compensation.
func (s *Store) DeleteBlob(ctx context.Context, key string) error {
	return s.blobs.Delete(ctx, key)
}

// InsertGenerationTx inserts the generation metadata and all format artifact
// records inside tx. Unique constraint violations on (project_id, generation)
// are mapped to ErrReportInProgress.
func (s *Store) InsertGenerationTx(ctx context.Context, tx pgx.Tx, gen GenerationRecord, artifacts []ArtifactRecord) error {
	countsJSON, err := json.Marshal(gen.Counts)
	if err != nil {
		return fmt.Errorf("report: marshal counts: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO report_generations (
			project_id, generation, report_id, generated_at, generated_by, schema_version, counts
		) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		gen.ProjectID,
		gen.Generation,
		gen.ReportID,
		gen.GeneratedAt.UTC().Truncate(time.Microsecond),
		gen.GeneratedBy,
		gen.SchemaVersion,
		countsJSON,
	); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrReportInProgress
		}
		return fmt.Errorf("report: insert generation: %w", err)
	}

	for _, art := range artifacts {
		if _, err := tx.Exec(ctx, `
			INSERT INTO report_artifacts (report_id, format, blob_key, size_bytes, sha256)
			VALUES ($1, $2, $3, $4, $5)`,
			art.ReportID,
			string(art.Format),
			art.BlobKey,
			art.SizeBytes,
			art.SHA256,
		); err != nil {
			return fmt.Errorf("report: insert artifact %s: %w", art.Format, err)
		}
	}
	return nil
}

// GetLatestArtifact loads the latest generation for projectID and decrypts and
// verifies the requested format. If no generation exists or the latest generation
// does not include format, it returns ErrReportNotFound (never falling back to
// older generations).
func (s *Store) GetLatestArtifact(ctx context.Context, projectID uuid.UUID, format Format) (*RetrievedArtifact, error) {
	if !format.Valid() {
		return nil, ErrReportNotFound
	}

	var (
		generation int
		reportID   uuid.UUID
	)
	if err := s.pool.QueryRow(ctx, `
		SELECT generation, report_id
		FROM report_generations
		WHERE project_id = $1
		ORDER BY generation DESC
		LIMIT 1`, projectID,
	).Scan(&generation, &reportID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrReportNotFound
		}
		return nil, fmt.Errorf("report: query latest generation: %w", err)
	}

	var (
		blobKey    string
		wantSHA256 []byte
	)
	if err := s.pool.QueryRow(ctx, `
		SELECT blob_key, sha256
		FROM report_artifacts
		WHERE report_id = $1 AND format = $2`, reportID, string(format),
	).Scan(&blobKey, &wantSHA256); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrReportNotFound
		}
		return nil, fmt.Errorf("report: query artifact metadata: %w", err)
	}

	rc, err := s.blobs.Open(ctx, blobKey)
	if err != nil {
		return nil, fmt.Errorf("%w: open blob: %w", ErrArtifactCorrupted, err)
	}
	ciphertext, readErr := io.ReadAll(rc)
	closeErr := rc.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: read blob: %w", ErrArtifactCorrupted, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: close blob: %w", ErrArtifactCorrupted, closeErr)
	}

	plaintext, err := s.envelope.Open(ciphertext, ReportAAD(projectID, reportID, format))
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt: %w", ErrArtifactCorrupted, err)
	}

	actualSum := sha256.Sum256(plaintext)
	if len(wantSHA256) != sha256.Size || subtle.ConstantTimeCompare(actualSum[:], wantSHA256) != 1 {
		return nil, fmt.Errorf("%w: sha256 mismatch", ErrArtifactCorrupted)
	}

	return &RetrievedArtifact{
		ProjectID:  projectID,
		Generation: generation,
		ReportID:   reportID,
		Format:     format,
		Content:    plaintext,
		SHA256:     actualSum[:],
	}, nil
}

// GetGenerationMetadata returns the metadata of a specific generation (useful in tests).
func (s *Store) GetGenerationMetadata(ctx context.Context, projectID uuid.UUID, generation int) (*GenerationRecord, error) {
	var (
		rec        GenerationRecord
		countsJSON []byte
	)
	if err := s.pool.QueryRow(ctx, `
		SELECT project_id, generation, report_id, generated_at, generated_by, schema_version, counts
		FROM report_generations
		WHERE project_id = $1 AND generation = $2`, projectID, generation,
	).Scan(&rec.ProjectID, &rec.Generation, &rec.ReportID, &rec.GeneratedAt, &rec.GeneratedBy, &rec.SchemaVersion, &countsJSON); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrReportNotFound
		}
		return nil, fmt.Errorf("report: query generation metadata: %w", err)
	}
	if err := json.Unmarshal(countsJSON, &rec.Counts); err != nil {
		return nil, fmt.Errorf("report: unmarshal counts: %w", err)
	}
	return &rec, nil
}
