package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
)

// CandidateRepository persists and reads validated candidates and candidate_rejected warnings.
type CandidateRepository struct {
	pool *pgxpool.Pool
}

// NewCandidateRepository returns a CandidateRepository backed by pool.
func NewCandidateRepository(pool *pgxpool.Pool) *CandidateRepository {
	return &CandidateRepository{pool: pool}
}

// SaveCandidates saves candidates and candidate_rejected warnings in a single
// transaction after locking the project row and verifying state == investigating.
// Returns (false, nil) without writing if the project is no longer investigating.
func (r *CandidateRepository) SaveCandidates(ctx context.Context, projectID uuid.UUID, cands []checks.Candidate, rejected []static.Warning) (bool, error) {
	saved := false
	err := db.WithTx(ctx, r.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(txCtx, `SELECT state FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&state); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return project.ErrNotFound
			}
			return fmt.Errorf("lock project state: %w", err)
		}
		if state != string(project.StateInvestigating) {
			return nil
		}

		for _, c := range cands {
			ruleIDs := c.RuleIDs
			if ruleIDs == nil {
				ruleIDs = []string{}
			}
			if _, err := tx.Exec(txCtx, `
				INSERT INTO candidates (
					project_id, id, class, endpoint_id, source_file, source_line,
					discriminator, rationale, tentative_severity, rule_ids
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				projectID, c.ID, string(c.Class), c.Endpoint.ID,
				c.SourceRef.File, c.SourceRef.Line,
				c.Discriminator, c.Rationale, string(c.Tentative), ruleIDs,
			); err != nil {
				return fmt.Errorf("insert candidate %q: %w", c.ID, err)
			}
		}

		for _, w := range rejected {
			detailJSON := []byte("{}")
			if len(w.Detail) > 0 {
				var mErr error
				detailJSON, mErr = json.Marshal(w.Detail)
				if mErr != nil {
					return fmt.Errorf("marshal candidate_rejected detail: %w", mErr)
				}
			}
			var filePtr, epPtr *string
			var linePtr *int
			if w.File != "" {
				f := w.File
				filePtr = &f
			}
			if w.Line >= 1 {
				l := w.Line
				linePtr = &l
			}
			if w.EndpointID != "" {
				ep := w.EndpointID
				epPtr = &ep
			}
			if _, err := tx.Exec(txCtx, `
				INSERT INTO investigation_warnings (
					project_id, code, message, file, line, endpoint_id, detail
				) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				projectID, w.Code, w.Message, filePtr, linePtr, epPtr, detailJSON,
			); err != nil {
				return fmt.Errorf("insert candidate_rejected warning: %w", err)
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

// Candidates loads all persisted candidates for projectID ordered by
// (class, endpoint_id, source_file, source_line, id).
func (r *CandidateRepository) Candidates(ctx context.Context, projectID uuid.UUID) ([]checks.Candidate, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, class, endpoint_id, source_file, source_line,
		       discriminator, rationale, tentative_severity, rule_ids
		FROM candidates
		WHERE project_id = $1
		ORDER BY class ASC, endpoint_id ASC, source_file ASC, source_line ASC, id ASC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("query candidates: %w", err)
	}
	defer rows.Close()

	out := []checks.Candidate{}
	for rows.Next() {
		var (
			id, classStr, epID, srcFile, disc, rationale, sevStr string
			srcLine                                              int
			ruleIDs                                              []string
		)
		if err := rows.Scan(&id, &classStr, &epID, &srcFile, &srcLine, &disc, &rationale, &sevStr, &ruleIDs); err != nil {
			return nil, fmt.Errorf("scan candidate: %w", err)
		}
		if len(ruleIDs) == 0 {
			ruleIDs = nil
		}
		out = append(out, checks.Candidate{
			ID:            id,
			Class:         model.VulnClass(classStr),
			Endpoint:      model.EndpointRef{ID: epID},
			SourceRef:     &model.SourceLocation{File: srcFile, Line: srcLine},
			Discriminator: disc,
			Rationale:     rationale,
			Tentative:     model.Severity(sevStr),
			RuleIDs:       ruleIDs,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate candidates: %w", err)
	}
	return out, nil
}
