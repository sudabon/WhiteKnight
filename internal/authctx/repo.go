package authctx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/project"
)

// DBTX is satisfied by pgx.Tx, *pgxpool.Pool, and *pgx.Conn.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ContextWithSecret pairs a stored Context with its decrypted Secret.
type ContextWithSecret struct {
	Context Context
	Secret  Secret
}

// Repository persists and loads authentication contexts in PostgreSQL,
// encrypting secrets at rest with Envelope.
type Repository struct {
	envelope *crypto.Envelope
}

// NewRepository constructs a Repository using envelope for secret encryption.
func NewRepository(envelope *crypto.Envelope) *Repository {
	return &Repository{envelope: envelope}
}

func secretAAD(projectID, id uuid.UUID) []byte {
	return []byte("authctx:v1|" + projectID.String() + "|" + id.String())
}

// ProjectExists reports whether a project with projectID exists.
func (r *Repository) ProjectExists(ctx context.Context, q DBTX, projectID uuid.UUID) (bool, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return false, fmt.Errorf("authctx: check project: %w", err)
	}
	return exists, nil
}

// Insert encrypts secret bound to (project_id, id) and inserts rec into auth_contexts.
func (r *Repository) Insert(ctx context.Context, q DBTX, rec Context, secret Secret) error {
	if r.envelope == nil {
		return errors.New("authctx: nil crypto envelope")
	}
	rawSecret := secret.Bytes()
	defer clear(rawSecret)

	ciphertext, err := r.envelope.Seal(rawSecret, secretAAD(rec.ProjectID, rec.ID))
	if err != nil {
		return fmt.Errorf("authctx: encrypt secret: %w", err)
	}

	knownJSON, err := json.Marshal(cloneKnownObjectIDs(rec.KnownObjectIDs))
	if err != nil {
		return fmt.Errorf("authctx: encode known_object_ids: %w", err)
	}

	var headerName *string
	if rec.Kind == KindAPIKey {
		h := rec.HeaderName
		headerName = &h
	}
	var cookieName *string
	if rec.Kind == KindCookie {
		c := rec.CookieName
		cookieName = &c
	}

	_, err = q.Exec(ctx, `
		INSERT INTO auth_contexts (
			id, project_id, name, kind, header_name, cookie_name,
			secret_ciphertext, known_object_ids, created_by, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		rec.ID,
		rec.ProjectID,
		rec.Name,
		string(rec.Kind),
		headerName,
		cookieName,
		ciphertext,
		knownJSON,
		rec.CreatedBy,
		rec.CreatedAt.Time(),
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrAlreadyExists
		}
		return fmt.Errorf("authctx: insert row: %w", err)
	}
	return nil
}

// ListActive returns all non-deleted auth contexts for projectID ordered by name
// ascending in byte order (COLLATE "C"). Secrets are never read or decrypted.
func (r *Repository) ListActive(ctx context.Context, q DBTX, projectID uuid.UUID) ([]Context, error) {
	rows, err := q.Query(ctx, `
		SELECT id, project_id, name, kind, header_name, cookie_name,
		       known_object_ids, created_by, created_at
		FROM auth_contexts
		WHERE project_id = $1 AND deleted_at IS NULL
		ORDER BY name COLLATE "C" ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("authctx: list active: %w", err)
	}
	defer rows.Close()

	out := make([]Context, 0)
	for rows.Next() {
		c, err := scanContext(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authctx: iterate active: %w", err)
	}
	return out, nil
}

// ListActiveWithSecrets returns all active auth contexts for projectID ordered
// by name ascending in byte order, decrypting every secret. Fails on any decryption error.
func (r *Repository) ListActiveWithSecrets(ctx context.Context, q DBTX, projectID uuid.UUID) ([]ContextWithSecret, error) {
	if r.envelope == nil {
		return nil, errors.New("authctx: nil crypto envelope")
	}
	rows, err := q.Query(ctx, `
		SELECT id, project_id, name, kind, header_name, cookie_name,
		       secret_ciphertext, known_object_ids, created_by, created_at
		FROM auth_contexts
		WHERE project_id = $1 AND deleted_at IS NULL
		ORDER BY name COLLATE "C" ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("authctx: list active with secrets: %w", err)
	}
	defer rows.Close()

	out := make([]ContextWithSecret, 0)
	for rows.Next() {
		item, err := r.scanContextWithSecret(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authctx: iterate active with secrets: %w", err)
	}
	return out, nil
}

// ListActiveSecretsForTarget returns decrypted secrets only for active rows in
// projectID that match kind and target header_name (case-insensitive for apikey)
// or cookie_name (exact for cookie). Fails on any decryption error.
func (r *Repository) ListActiveSecretsForTarget(
	ctx context.Context,
	q DBTX,
	projectID uuid.UUID,
	kind Kind,
	headerName, cookieName string,
) ([]Secret, error) {
	if r.envelope == nil {
		return nil, errors.New("authctx: nil crypto envelope")
	}
	rows, err := q.Query(ctx, `
		SELECT id, project_id, header_name, cookie_name, secret_ciphertext
		FROM auth_contexts
		WHERE project_id = $1 AND kind = $2 AND deleted_at IS NULL`,
		projectID, string(kind),
	)
	if err != nil {
		return nil, fmt.Errorf("authctx: list active secrets by kind: %w", err)
	}
	defer rows.Close()

	out := make([]Secret, 0)
	for rows.Next() {
		var (
			id         uuid.UUID
			projID     uuid.UUID
			hdr        *string
			cookie     *string
			ciphertext []byte
		)
		if err := rows.Scan(&id, &projID, &hdr, &cookie, &ciphertext); err != nil {
			return nil, fmt.Errorf("authctx: scan secret row: %w", err)
		}
		switch kind {
		case KindAPIKey:
			if hdr == nil || !strings.EqualFold(*hdr, headerName) {
				continue
			}
		case KindCookie:
			if cookie == nil || *cookie != cookieName {
				continue
			}
		}
		plain, err := r.envelope.Open(ciphertext, secretAAD(projID, id))
		if err != nil {
			return nil, fmt.Errorf("authctx: decrypt secret for row %s: %w", id, err)
		}
		sec := NewSecret(plain)
		clear(plain)
		out = append(out, sec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authctx: iterate secret rows: %w", err)
	}
	return out, nil
}

// ListAllSecrets returns decrypted secrets for all rows (active and soft-deleted)
// belonging to projectID. Fails if any row cannot be decrypted.
func (r *Repository) ListAllSecrets(ctx context.Context, q DBTX, projectID uuid.UUID) ([]Secret, error) {
	if r.envelope == nil {
		return nil, errors.New("authctx: nil crypto envelope")
	}
	rows, err := q.Query(ctx, `
		SELECT id, project_id, secret_ciphertext
		FROM auth_contexts
		WHERE project_id = $1
		ORDER BY created_at ASC, id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("authctx: list all secrets: %w", err)
	}
	defer rows.Close()

	out := make([]Secret, 0)
	for rows.Next() {
		var (
			id         uuid.UUID
			projID     uuid.UUID
			ciphertext []byte
		)
		if err := rows.Scan(&id, &projID, &ciphertext); err != nil {
			return nil, fmt.Errorf("authctx: scan all secrets row: %w", err)
		}
		plain, err := r.envelope.Open(ciphertext, secretAAD(projID, id))
		if err != nil {
			return nil, fmt.Errorf("authctx: decrypt secret for row %s: %w", id, err)
		}
		sec := NewSecret(plain)
		clear(plain)
		out = append(out, sec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authctx: iterate all secrets: %w", err)
	}
	return out, nil
}

// SoftDelete marks the active row with exact name as deleted and returns it.
// Returns ErrNotFound if no matching active row exists.
func (r *Repository) SoftDelete(
	ctx context.Context,
	q DBTX,
	projectID uuid.UUID,
	name, deletedBy string,
	deletedAt time.Time,
) (Context, error) {
	var (
		c          Context
		kindStr    string
		headerName *string
		cookieName *string
		knownRaw   []byte
		createdAt  time.Time
		delBy      *string
		delAt      *time.Time
	)
	err := q.QueryRow(ctx, `
		UPDATE auth_contexts
		SET deleted_by = $3,
		    deleted_at = $4
		WHERE project_id = $1 AND name = $2 AND deleted_at IS NULL
		RETURNING id, project_id, name, kind, header_name, cookie_name,
		          known_object_ids, created_by, created_at, deleted_by, deleted_at`,
		projectID, name, deletedBy, deletedAt.UTC(),
	).Scan(
		&c.ID, &c.ProjectID, &c.Name, &kindStr, &headerName, &cookieName,
		&knownRaw, &c.CreatedBy, &createdAt, &delBy, &delAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Context{}, ErrNotFound
		}
		return Context{}, fmt.Errorf("authctx: soft delete: %w", err)
	}

	c.Kind = Kind(kindStr)
	if headerName != nil {
		c.HeaderName = *headerName
	}
	if cookieName != nil {
		c.CookieName = *cookieName
	}
	known, err := decodeKnownObjectIDs(knownRaw)
	if err != nil {
		return Context{}, err
	}
	c.KnownObjectIDs = known
	c.CreatedAt = project.Timestamp(createdAt.UTC())
	c.DeletedBy = delBy
	if delAt != nil {
		t := delAt.UTC()
		c.DeletedAt = &t
	}
	return c, nil
}

func scanContext(rows pgx.Rows) (Context, error) {
	var (
		c          Context
		kindStr    string
		headerName *string
		cookieName *string
		knownRaw   []byte
		createdAt  time.Time
	)
	if err := rows.Scan(
		&c.ID, &c.ProjectID, &c.Name, &kindStr, &headerName, &cookieName,
		&knownRaw, &c.CreatedBy, &createdAt,
	); err != nil {
		return Context{}, fmt.Errorf("authctx: scan row: %w", err)
	}
	c.Kind = Kind(kindStr)
	if headerName != nil {
		c.HeaderName = *headerName
	}
	if cookieName != nil {
		c.CookieName = *cookieName
	}
	known, err := decodeKnownObjectIDs(knownRaw)
	if err != nil {
		return Context{}, err
	}
	c.KnownObjectIDs = known
	c.CreatedAt = project.Timestamp(createdAt.UTC())
	return c, nil
}

func (r *Repository) scanContextWithSecret(rows pgx.Rows) (ContextWithSecret, error) {
	var (
		c          Context
		kindStr    string
		headerName *string
		cookieName *string
		ciphertext []byte
		knownRaw   []byte
		createdAt  time.Time
	)
	if err := rows.Scan(
		&c.ID, &c.ProjectID, &c.Name, &kindStr, &headerName, &cookieName,
		&ciphertext, &knownRaw, &c.CreatedBy, &createdAt,
	); err != nil {
		return ContextWithSecret{}, fmt.Errorf("authctx: scan row with secret: %w", err)
	}
	c.Kind = Kind(kindStr)
	if headerName != nil {
		c.HeaderName = *headerName
	}
	if cookieName != nil {
		c.CookieName = *cookieName
	}
	known, err := decodeKnownObjectIDs(knownRaw)
	if err != nil {
		return ContextWithSecret{}, err
	}
	c.KnownObjectIDs = known
	c.CreatedAt = project.Timestamp(createdAt.UTC())

	plain, err := r.envelope.Open(ciphertext, secretAAD(c.ProjectID, c.ID))
	if err != nil {
		return ContextWithSecret{}, fmt.Errorf("authctx: decrypt secret for %q: %w", c.Name, err)
	}
	sec := NewSecret(plain)
	clear(plain)
	return ContextWithSecret{Context: c, Secret: sec}, nil
}

func decodeKnownObjectIDs(raw []byte) (map[string][]string, error) {
	if len(raw) == 0 {
		return map[string][]string{}, nil
	}
	var m map[string][]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("authctx: decode known_object_ids: %w", err)
	}
	if m == nil {
		return map[string][]string{}, nil
	}
	return m, nil
}
