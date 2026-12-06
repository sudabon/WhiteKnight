package project

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	DefaultListLimit = 50
	MaxListLimit     = 200
)

var (
	// ErrNotFound indicates a project ID does not exist.
	ErrNotFound = errors.New("project: not found")
	// ErrInvalidCursor indicates a malformed or tampered pagination cursor.
	ErrInvalidCursor = errors.New("project: invalid cursor")
)

type listCursor struct {
	CreatedAt string `json:"created_at"`
	ID        string `json:"id"`
}

// EncodeCursor encodes a (created_at, id) keyset position into an opaque base64url token.
func EncodeCursor(createdAt time.Time, id uuid.UUID) (string, error) {
	raw, err := json.Marshal(listCursor{
		CreatedAt: createdAt.UTC().Format(time.RFC3339Nano),
		ID:        id.String(),
	})
	if err != nil {
		return "", fmt.Errorf("encode cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeCursor decodes and validates a keyset pagination cursor.
func DecodeCursor(token string) (time.Time, uuid.UUID, error) {
	if token == "" {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	var c listCursor
	if err = json.Unmarshal(raw, &c); err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	if c.CreatedAt == "" || c.ID == "" {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	ts, err := time.Parse(time.RFC3339Nano, c.CreatedAt)
	if err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	id, err := uuid.Parse(c.ID)
	if err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	return ts.UTC(), id, nil
}

// Repository persists and queries projects and their state transitions.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository constructs a Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

type queryRunner interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// InsertTx inserts a newly created project and its initial (null -> created) transition
// inside the caller's transaction.
func (r *Repository) InsertTx(ctx context.Context, tx pgx.Tx, p *Project) (Transition, error) {
	prefixes := make([]netip.Prefix, len(p.AllowedInternalCIDRs))
	for i, s := range p.AllowedInternalCIDRs {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return Transition{}, fmt.Errorf("parse cidr %q: %w", s, err)
		}
		prefixes[i] = pref.Masked()
	}

	_, err := tx.Exec(ctx, `
		INSERT INTO projects (
			id, name, start_url, allowed_api_domains, allowed_internal_cidrs,
			rate_limit_rps, max_concurrency, request_timeout_seconds,
			state, failure_code, failure_message,
			created_by, created_at, updated_at, state_changed_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8,
			$9, NULL, NULL,
			$10, $11, $12, $13
		)`,
		p.ID, p.Name, p.StartURL, p.AllowedAPIDomains, prefixes,
		p.RateLimitRPS, p.MaxConcurrency, p.RequestTimeoutSeconds,
		string(p.State),
		p.CreatedBy, p.CreatedAt.Time(), p.UpdatedAt.Time(), p.StateChangedAt.Time(),
	)
	if err != nil {
		return Transition{}, fmt.Errorf("insert project: %w", err)
	}

	var trID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO project_state_transitions (project_id, from_state, to_state, actor, at)
		VALUES ($1, NULL, $2, $3, $4)
		RETURNING id`,
		p.ID, string(p.State), p.CreatedBy, p.StateChangedAt.Time(),
	).Scan(&trID)
	if err != nil {
		return Transition{}, fmt.Errorf("insert initial transition: %w", err)
	}

	tr := Transition{
		ID:        trID,
		ProjectID: p.ID,
		From:      nil,
		To:        p.State,
		At:        p.StateChangedAt,
		Actor:     p.CreatedBy,
	}
	return tr, nil
}

// Get returns a project and all its transitions ordered oldest-first.
func (r *Repository) Get(ctx context.Context, id uuid.UUID) (*Project, error) {
	return r.getWith(ctx, r.pool, id)
}

// GetTx returns a project and its transitions using tx.
func (r *Repository) GetTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*Project, error) {
	return r.getWith(ctx, tx, id)
}

func (r *Repository) getWith(ctx context.Context, q queryRunner, id uuid.UUID) (*Project, error) {
	var (
		p            Project
		cidrs        []netip.Prefix
		stateStr     string
		failureCode  *string
		failureMsg   *string
		createdAt    time.Time
		updatedAt    time.Time
		stateChanged time.Time
	)

	err := q.QueryRow(ctx, `
		SELECT
			id, name, start_url, allowed_api_domains, allowed_internal_cidrs,
			rate_limit_rps, max_concurrency, request_timeout_seconds,
			state, failure_code, failure_message,
			created_by, created_at, updated_at, state_changed_at
		FROM projects
		WHERE id = $1`, id,
	).Scan(
		&p.ID, &p.Name, &p.StartURL, &p.AllowedAPIDomains, &cidrs,
		&p.RateLimitRPS, &p.MaxConcurrency, &p.RequestTimeoutSeconds,
		&stateStr, &failureCode, &failureMsg,
		&p.CreatedBy, &createdAt, &updatedAt, &stateChanged,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query project: %w", err)
	}

	p.State = State(stateStr)
	if p.AllowedAPIDomains == nil {
		p.AllowedAPIDomains = []string{}
	}
	p.AllowedInternalCIDRs = make([]string, len(cidrs))
	for i, pref := range cidrs {
		p.AllowedInternalCIDRs[i] = pref.Masked().String()
	}
	if failureCode != nil {
		msg := ""
		if failureMsg != nil {
			msg = *failureMsg
		}
		p.Failure = &Failure{Code: *failureCode, Message: msg}
	}
	p.CreatedAt = Timestamp(createdAt.UTC())
	p.UpdatedAt = Timestamp(updatedAt.UTC())
	p.StateChangedAt = Timestamp(stateChanged.UTC())

	rows, err := q.Query(ctx, `
		SELECT id, project_id, from_state, to_state, actor, at
		FROM project_state_transitions
		WHERE project_id = $1
		ORDER BY id ASC`, id,
	)
	if err != nil {
		return nil, fmt.Errorf("query project transitions: %w", err)
	}
	defer rows.Close()

	transitions := make([]Transition, 0)
	for rows.Next() {
		var (
			tr      Transition
			fromStr *string
			toStr   string
			at      time.Time
		)
		if err := rows.Scan(&tr.ID, &tr.ProjectID, &fromStr, &toStr, &tr.Actor, &at); err != nil {
			return nil, fmt.Errorf("scan transition: %w", err)
		}
		if fromStr != nil {
			st := State(*fromStr)
			tr.From = &st
		}
		tr.To = State(toStr)
		tr.At = Timestamp(at.UTC())
		transitions = append(transitions, tr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate transitions: %w", err)
	}

	p.Transitions = transitions
	return &p, nil
}

// List returns projects ordered by (created_at DESC, id DESC) with optional state filtering and keyset cursor.
func (r *Repository) List(ctx context.Context, params ListParams) (ListResult, error) {
	limit := params.Limit
	if limit <= 0 {
		limit = DefaultListLimit
	}

	var (
		hasCursor bool
		cursorTS  time.Time
		cursorID  uuid.UUID
	)
	if params.Cursor != "" {
		ts, id, err := DecodeCursor(params.Cursor)
		if err != nil {
			return ListResult{}, err
		}
		hasCursor = true
		cursorTS = ts
		cursorID = id
	}

	args := make([]any, 0, 4)
	query := `
		SELECT id, name, state, failure_code, failure_message, created_by, created_at, state_changed_at
		FROM projects
		WHERE 1=1`

	if params.State != nil {
		args = append(args, string(*params.State))
		query += fmt.Sprintf(" AND state = $%d", len(args))
	}
	if hasCursor {
		args = append(args, cursorTS, cursorID)
		query += fmt.Sprintf(" AND (created_at, id) < ($%d, $%d)", len(args)-1, len(args))
	}
	args = append(args, limit+1)
	query += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return ListResult{}, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()

	items := make([]ProjectSummary, 0, limit+1)
	for rows.Next() {
		var (
			item         ProjectSummary
			stateStr     string
			failureCode  *string
			failureMsg   *string
			createdAt    time.Time
			stateChanged time.Time
		)
		if err := rows.Scan(&item.ID, &item.Name, &stateStr, &failureCode, &failureMsg, &item.CreatedBy, &createdAt, &stateChanged); err != nil {
			return ListResult{}, fmt.Errorf("scan project summary: %w", err)
		}
		item.State = State(stateStr)
		if failureCode != nil {
			msg := ""
			if failureMsg != nil {
				msg = *failureMsg
			}
			item.Failure = &Failure{Code: *failureCode, Message: msg}
		}
		item.CreatedAt = Timestamp(createdAt.UTC())
		item.StateChangedAt = Timestamp(stateChanged.UTC())
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return ListResult{}, fmt.Errorf("iterate project summaries: %w", err)
	}

	var nextCursor *string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		enc, err := EncodeCursor(last.CreatedAt.Time(), last.ID)
		if err != nil {
			return ListResult{}, err
		}
		nextCursor = &enc
	}

	return ListResult{
		Items:      items,
		NextCursor: nextCursor,
	}, nil
}
