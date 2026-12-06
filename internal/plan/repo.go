package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/project"
)

// DBTX is satisfied by pgx.Tx, *pgxpool.Pool, and *pgx.Conn.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Repository persists and reads candidate_plans rows.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository constructs a plan Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// SaveBatchIfInvestigating saves all plans in a single transaction after
// locking the project row with FOR UPDATE and verifying state == investigating.
// If the project is no longer investigating (for example cancelled), nothing is
// written and (false, nil) is returned.
func (r *Repository) SaveBatchIfInvestigating(ctx context.Context, projectID uuid.UUID, results []PlanResult) (bool, error) {
	saved := false
	err := db.WithTx(ctx, r.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var state string
		if qErr := tx.QueryRow(txCtx, `SELECT state FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&state); qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return project.ErrNotFound
			}
			return fmt.Errorf("plan: lock project state: %w", qErr)
		}
		if state != string(project.StateInvestigating) {
			return nil
		}

		for _, res := range results {
			res.ProjectID = projectID
			if uErr := r.UpsertTx(txCtx, tx, res); uErr != nil {
				return uErr
			}
		}

		saved = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return saved, nil
}

// UpsertTx inserts or updates one candidate_plans row inside q (typically a pgx.Tx).
func (r *Repository) UpsertTx(ctx context.Context, q DBTX, res PlanResult) error {
	if q == nil {
		q = r.pool
	}
	plannedAt := res.PlannedAt
	if plannedAt.IsZero() {
		plannedAt = time.Now().UTC()
	}
	plannedAt = plannedAt.UTC().Truncate(time.Microsecond)

	var (
		baseURL      *string
		reqsJSON     []byte
		credsJSON    []byte
		planHash     *string
		unappCode    *string
		unappMessage *string
	)
	if res.Approvable {
		bu := res.BaseURL
		baseURL = &bu
		ph := res.PlanHash
		planHash = &ph

		reqs := res.Requests
		if reqs == nil {
			reqs = []checks.PlannedRequest{}
		}
		var err error
		reqsJSON, err = json.Marshal(reqs)
		if err != nil {
			return fmt.Errorf("plan: marshal requests for %q: %w", res.CandidateID, err)
		}

		creds := res.Credentials
		if creds == nil {
			creds = []CredBinding{}
		}
		credsJSON, err = json.Marshal(creds)
		if err != nil {
			return fmt.Errorf("plan: marshal credentials for %q: %w", res.CandidateID, err)
		}
	} else {
		code := res.UnapprovableCode
		unappCode = &code
		msg := res.UnapprovableMessage
		unappMessage = &msg
	}

	if _, err := q.Exec(ctx, `
		INSERT INTO candidate_plans (
			project_id, candidate_id, approvable, destructive,
			base_url, requests, credentials, plan_hash,
			unapprovable_code, unapprovable_message, planned_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (project_id, candidate_id) DO UPDATE SET
			approvable           = EXCLUDED.approvable,
			destructive          = EXCLUDED.destructive,
			base_url             = EXCLUDED.base_url,
			requests             = EXCLUDED.requests,
			credentials          = EXCLUDED.credentials,
			plan_hash            = EXCLUDED.plan_hash,
			unapprovable_code    = EXCLUDED.unapprovable_code,
			unapprovable_message = EXCLUDED.unapprovable_message,
			planned_at           = EXCLUDED.planned_at`,
		res.ProjectID, res.CandidateID, res.Approvable, res.Destructive,
		baseURL, reqsJSON, credsJSON, planHash,
		unappCode, unappMessage, plannedAt,
	); err != nil {
		return fmt.Errorf("plan: upsert candidate plan %q: %w", res.CandidateID, err)
	}
	return nil
}

// ListByProject returns all persisted plans for projectID ordered by candidate_id ASC.
// If q is nil, r.pool is used.
func (r *Repository) ListByProject(ctx context.Context, q DBTX, projectID uuid.UUID) ([]PlanResult, error) {
	if q == nil {
		q = r.pool
	}
	rows, err := q.Query(ctx, `
		SELECT project_id, candidate_id, approvable, destructive,
		       base_url, requests, credentials, plan_hash,
		       unapprovable_code, unapprovable_message, planned_at
		FROM candidate_plans
		WHERE project_id = $1
		ORDER BY candidate_id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("plan: list candidate plans: %w", err)
	}
	defer rows.Close()

	out := make([]PlanResult, 0)
	for rows.Next() {
		item, scanErr := scanPlanRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("plan: iterate candidate plans: %w", err)
	}
	return out, nil
}

// ListMapByProject returns all persisted plans for projectID keyed by candidate_id.
func (r *Repository) ListMapByProject(ctx context.Context, q DBTX, projectID uuid.UUID) (map[string]PlanResult, error) {
	list, err := r.ListByProject(ctx, q, projectID)
	if err != nil {
		return nil, err
	}
	m := make(map[string]PlanResult, len(list))
	for _, p := range list {
		m[p.CandidateID] = p
	}
	return m, nil
}

// Get loads a single candidate plan. Returns (zero, false, nil) if not found.
func (r *Repository) Get(ctx context.Context, q DBTX, projectID uuid.UUID, candidateID string) (PlanResult, bool, error) {
	if q == nil {
		q = r.pool
	}
	row := q.QueryRow(ctx, `
		SELECT project_id, candidate_id, approvable, destructive,
		       base_url, requests, credentials, plan_hash,
		       unapprovable_code, unapprovable_message, planned_at
		FROM candidate_plans
		WHERE project_id = $1 AND candidate_id = $2`,
		projectID, candidateID,
	)
	item, err := scanPlanRow(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanResult{}, false, nil
		}
		return PlanResult{}, false, err
	}
	return item, true, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPlanRow(s rowScanner) (PlanResult, error) {
	var (
		res          PlanResult
		baseURL      *string
		reqsJSON     []byte
		credsJSON    []byte
		planHash     *string
		unappCode    *string
		unappMessage *string
		plannedAt    time.Time
	)
	if err := s.Scan(
		&res.ProjectID, &res.CandidateID, &res.Approvable, &res.Destructive,
		&baseURL, &reqsJSON, &credsJSON, &planHash,
		&unappCode, &unappMessage, &plannedAt,
	); err != nil {
		return PlanResult{}, fmt.Errorf("plan: scan candidate plan: %w", err)
	}
	res.PlannedAt = plannedAt.UTC()
	if baseURL != nil {
		res.BaseURL = *baseURL
	}
	if planHash != nil {
		res.PlanHash = *planHash
	}
	if unappCode != nil {
		res.UnapprovableCode = *unappCode
	}
	if unappMessage != nil {
		res.UnapprovableMessage = *unappMessage
	}
	if len(reqsJSON) > 0 {
		var reqs []checks.PlannedRequest
		if err := json.Unmarshal(reqsJSON, &reqs); err != nil {
			return PlanResult{}, fmt.Errorf("plan: unmarshal requests for %q: %w", res.CandidateID, err)
		}
		res.Requests = reqs
	}
	if len(credsJSON) > 0 {
		var creds []CredBinding
		if err := json.Unmarshal(credsJSON, &creds); err != nil {
			return PlanResult{}, fmt.Errorf("plan: unmarshal credentials for %q: %w", res.CandidateID, err)
		}
		res.Credentials = creds
	}
	return res, nil
}
