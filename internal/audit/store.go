package audit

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
)

// DBTX is satisfied by pgx.Tx, *pgxpool.Pool, and *pgx.Conn, so events can be
// recorded inside the caller's transaction.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrDecryptionFailed marks a stored event whose detail could not be decrypted.
var ErrDecryptionFailed = errors.New("audit: detail decryption failed")

// Store persists audit events. It only implements INSERT and SELECT.
type Store struct {
	envelope *crypto.Envelope
}

// NewStore returns a Store that encrypts details with envelope.
func NewStore(envelope *crypto.Envelope) *Store {
	return &Store{envelope: envelope}
}

// detailAAD binds an encrypted detail to its event, so ciphertext moved to
// another row fails authentication.
func detailAAD(id, projectID uuid.UUID, typ EventType) []byte {
	return []byte("audit:v1|" + id.String() + "|" + projectID.String() + "|" + string(typ))
}

// Insert validates, encrypts, and inserts ev using q.
func (s *Store) Insert(ctx context.Context, q DBTX, ev Event) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	summary, err := json.Marshal(ev.Summary)
	if err != nil {
		return fmt.Errorf("audit: encode summary: %w", err)
	}
	detail, err := json.Marshal(ev.Detail)
	if err != nil {
		return fmt.Errorf("audit: encode detail: %w", err)
	}
	ciphertext, err := s.envelope.Seal(detail, detailAAD(ev.ID, ev.ProjectID, ev.Type))
	if err != nil {
		return fmt.Errorf("audit: encrypt detail: %w", err)
	}
	keyID, err := crypto.EnvelopeKeyID(ciphertext)
	if err != nil {
		return fmt.Errorf("audit: read detail key id: %w", err)
	}

	var actorID *string
	if ev.Actor.ID != "" {
		actorID = &ev.Actor.ID
	}
	_, err = q.Exec(ctx, `
		INSERT INTO audit_events (
			id, project_id, type, occurred_at, actor_kind, actor_id,
			summary, detail_ciphertext, detail_key_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		ev.ID, ev.ProjectID, string(ev.Type), ev.OccurredAt.UTC().Truncate(time.Millisecond),
		string(ev.Actor.Kind), actorID, summary, ciphertext, keyID,
	)
	if err != nil {
		return fmt.Errorf("audit: insert event: %w", err)
	}
	return nil
}

// StoredEvent is a persisted event with its detail decrypted. When decryption
// fails, Detail is nil and DetailErr wraps ErrDecryptionFailed.
type StoredEvent struct {
	Seq        int64
	ID         uuid.UUID
	ProjectID  uuid.UUID
	Type       EventType
	OccurredAt time.Time
	Actor      Actor
	Summary    json.RawMessage
	Detail     json.RawMessage
	DetailErr  error
}

// ListFilter selects events of one project, ordered by seq ascending.
type ListFilter struct {
	ProjectID uuid.UUID
	Types     []EventType
	Since     *time.Time // inclusive
	Until     *time.Time // exclusive
	AfterSeq  int64
	Limit     int
}

// List returns at most f.Limit events matching f. A detail that cannot be
// decrypted is reported per event and does not fail the whole list.
func (s *Store) List(ctx context.Context, q DBTX, f ListFilter) ([]StoredEvent, error) {
	args := []any{f.ProjectID}
	var where strings.Builder
	where.WriteString("project_id = $1")
	if len(f.Types) > 0 {
		types := make([]string, len(f.Types))
		for i, t := range f.Types {
			types[i] = string(t)
		}
		args = append(args, types)
		fmt.Fprintf(&where, " AND type = ANY($%d)", len(args))
	}
	if f.Since != nil {
		args = append(args, f.Since.UTC())
		fmt.Fprintf(&where, " AND occurred_at >= $%d", len(args))
	}
	if f.Until != nil {
		args = append(args, f.Until.UTC())
		fmt.Fprintf(&where, " AND occurred_at < $%d", len(args))
	}
	if f.AfterSeq > 0 {
		args = append(args, f.AfterSeq)
		fmt.Fprintf(&where, " AND seq > $%d", len(args))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT seq, id, project_id, type, occurred_at, actor_kind, actor_id, summary, detail_ciphertext
		FROM audit_events
		WHERE %s
		ORDER BY seq ASC
		LIMIT $%d`, where.String(), len(args))

	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: list events: %w", err)
	}
	defer rows.Close()

	var out []StoredEvent
	for rows.Next() {
		var (
			ev         StoredEvent
			typ        string
			actorKind  string
			actorID    *string
			ciphertext []byte
		)
		if err := rows.Scan(&ev.Seq, &ev.ID, &ev.ProjectID, &typ, &ev.OccurredAt, &actorKind, &actorID, &ev.Summary, &ciphertext); err != nil {
			return nil, fmt.Errorf("audit: scan event: %w", err)
		}
		ev.Type = EventType(typ)
		ev.OccurredAt = ev.OccurredAt.UTC()
		ev.Actor = Actor{Kind: ActorKind(actorKind)}
		if actorID != nil {
			ev.Actor.ID = *actorID
		}
		plaintext, err := s.envelope.Open(ciphertext, detailAAD(ev.ID, ev.ProjectID, ev.Type))
		if err != nil || !json.Valid(plaintext) {
			ev.DetailErr = ErrDecryptionFailed
		} else {
			ev.Detail = plaintext
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: iterate events: %w", err)
	}
	return out, nil
}

// ProjectExists reports whether the project exists.
func (s *Store) ProjectExists(ctx context.Context, q DBTX, projectID uuid.UUID) (bool, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return false, fmt.Errorf("audit: check project: %w", err)
	}
	return exists, nil
}
