package static

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/model"
)

const currentModelSchemaVersion = 1

// ErrNotFound indicates that no static analysis results exist for a project.
var ErrNotFound = errors.New("static: results not found")

// Repository persists and loads static analysis models, runs, routes, and warnings.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates a Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// SaveResults persists the enriched CanonicalModel, static analysis run metadata,
// extracted routes, and warnings in a single database transaction.
//
// Immediately before writing, it locks the project row with SELECT ... FOR UPDATE
// and verifies the project is still in state "investigating". If not (e.g. cancelled),
// it aborts without writing any rows and returns (false, nil).
func (r *Repository) SaveResults(ctx context.Context, projectID uuid.UUID, res *Results) (bool, error) {
	if res == nil || res.Model == nil {
		return false, errors.New("static: results and model are required")
	}

	modelJSON, err := json.Marshal(res.Model)
	if err != nil {
		return false, fmt.Errorf("marshal canonical model: %w", err)
	}

	runID := res.Run.ID
	if runID == uuid.Nil {
		runID = uuid.New()
	}
	status := res.Run.Status
	if status == "" {
		status = RunStatusSucceeded
	}

	saved := false
	err = db.WithTx(ctx, r.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var state string
		if txErr := tx.QueryRow(txCtx, `SELECT state FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&state); txErr != nil {
			if errors.Is(txErr, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("lock project state: %w", txErr)
		}
		if state != "investigating" {
			return nil
		}

		if _, txErr := tx.Exec(txCtx, `
			INSERT INTO investigation_models (project_id, schema_version, model, created_at, updated_at)
			VALUES ($1, $2, $3, now(), now())
			ON CONFLICT (project_id) DO UPDATE
			SET schema_version = EXCLUDED.schema_version,
			    model = EXCLUDED.model,
			    updated_at = now()`,
			projectID, currentModelSchemaVersion, modelJSON,
		); txErr != nil {
			return fmt.Errorf("save investigation model: %w", txErr)
		}

		if _, txErr := tx.Exec(txCtx, `
			INSERT INTO static_analysis_runs (
				id, project_id, tool_version, rules_digest,
				scanned_files, excluded_files, findings_count, duration_ms, status
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			runID, projectID, res.Run.ToolVersion, res.Run.RulesDigest,
			res.Run.ScannedFiles, res.Run.ExcludedFiles, res.Run.FindingsCount,
			res.Run.Duration.Milliseconds(), status,
		); txErr != nil {
			return fmt.Errorf("save static analysis run: %w", txErr)
		}

		for _, rt := range res.Routes {
			paramMapJSON, mErr := marshalJSONMap(rt.ParamMap)
			if mErr != nil {
				return fmt.Errorf("marshal route param_map: %w", mErr)
			}
			if _, txErr := tx.Exec(txCtx, `
				INSERT INTO static_routes (
					project_id, framework, method, raw_path, normalized_path,
					reg_file, reg_line, handler_file, handler_line, handler_end_line,
					endpoint_id, match_kind, param_map
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
				projectID, rt.Framework, rt.Method, rt.RawPath, rt.NormalizedPath,
				rt.RegFile, rt.RegLine,
				nullString(rt.HandlerFile), nullPositiveInt(rt.HandlerLine), nullPositiveInt(rt.HandlerEndLine),
				nullString(rt.EndpointID), nullString(rt.MatchKind), paramMapJSON,
			); txErr != nil {
				return fmt.Errorf("save static route: %w", txErr)
			}
		}

		for _, w := range res.Warnings {
			detailJSON, mErr := marshalJSONAnyMap(w.Detail)
			if mErr != nil {
				return fmt.Errorf("marshal warning detail: %w", mErr)
			}
			if _, txErr := tx.Exec(txCtx, `
				INSERT INTO investigation_warnings (
					project_id, code, message, file, line, endpoint_id, detail
				) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				projectID, w.Code, w.Message,
				nullString(w.File), nullPositiveInt(w.Line), nullString(w.EndpointID), detailJSON,
			); txErr != nil {
				return fmt.Errorf("save investigation warning: %w", txErr)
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

// Results loads the saved CanonicalModel, latest static analysis run, extracted
// routes, and investigation warnings for projectID.
func (r *Repository) Results(ctx context.Context, projectID uuid.UUID) (*Results, error) {
	var rawModel []byte
	err := r.pool.QueryRow(ctx, `SELECT model FROM investigation_models WHERE project_id = $1`, projectID).Scan(&rawModel)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("load investigation model: %w", err)
	}

	var m model.CanonicalModel
	if uErr := json.Unmarshal(rawModel, &m); uErr != nil {
		return nil, fmt.Errorf("unmarshal investigation model: %w", uErr)
	}

	var run AnalysisRun
	var durMS int64
	err = r.pool.QueryRow(ctx, `
		SELECT id, project_id, tool_version, rules_digest,
		       scanned_files, excluded_files, findings_count, duration_ms, status
		FROM static_analysis_runs
		WHERE project_id = $1
		ORDER BY created_at DESC
		LIMIT 1`, projectID,
	).Scan(
		&run.ID, &run.ProjectID, &run.ToolVersion, &run.RulesDigest,
		&run.ScannedFiles, &run.ExcludedFiles, &run.FindingsCount, &durMS, &run.Status,
	)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("load static analysis run: %w", err)
	}
	run.Duration = time.Duration(durMS) * time.Millisecond

	routeRows, err := r.pool.Query(ctx, `
		SELECT framework, method, raw_path, normalized_path, reg_file, reg_line,
		       handler_file, handler_line, handler_end_line, endpoint_id, match_kind, param_map
		FROM static_routes
		WHERE project_id = $1
		ORDER BY id ASC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("load static routes: %w", err)
	}
	defer routeRows.Close()

	routes := []Route{}
	for routeRows.Next() {
		var (
			rt            Route
			hFile, ep, mk *string
			hLine, hEnd   *int
			rawParamMap   []byte
		)
		if scanErr := routeRows.Scan(
			&rt.Framework, &rt.Method, &rt.RawPath, &rt.NormalizedPath, &rt.RegFile, &rt.RegLine,
			&hFile, &hLine, &hEnd, &ep, &mk, &rawParamMap,
		); scanErr != nil {
			return nil, fmt.Errorf("scan static route: %w", scanErr)
		}
		if hFile != nil {
			rt.HandlerFile = *hFile
		}
		if hLine != nil {
			rt.HandlerLine = *hLine
		}
		if hEnd != nil {
			rt.HandlerEndLine = *hEnd
		}
		if ep != nil {
			rt.EndpointID = *ep
		}
		if mk != nil {
			rt.MatchKind = *mk
		}
		if len(rawParamMap) > 0 {
			var pm map[string]string
			if uErr := json.Unmarshal(rawParamMap, &pm); uErr == nil && len(pm) > 0 {
				rt.ParamMap = pm
			}
		}
		routes = append(routes, rt)
	}
	if rowsErr := routeRows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("iterate static routes: %w", rowsErr)
	}

	warnRows, err := r.pool.Query(ctx, `
		SELECT code, message, file, line, endpoint_id, detail
		FROM investigation_warnings
		WHERE project_id = $1
		ORDER BY id ASC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("load investigation warnings: %w", err)
	}
	defer warnRows.Close()

	warnings := []Warning{}
	for warnRows.Next() {
		var (
			w         Warning
			file, ep  *string
			line      *int
			rawDetail []byte
		)
		if err := warnRows.Scan(&w.Code, &w.Message, &file, &line, &ep, &rawDetail); err != nil {
			return nil, fmt.Errorf("scan investigation warning: %w", err)
		}
		if file != nil {
			w.File = *file
		}
		if line != nil {
			w.Line = *line
		}
		if ep != nil {
			w.EndpointID = *ep
		}
		if len(rawDetail) > 0 {
			var det map[string]any
			if err := json.Unmarshal(rawDetail, &det); err == nil && len(det) > 0 {
				w.Detail = det
			}
		}
		warnings = append(warnings, w)
	}
	if err := warnRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate investigation warnings: %w", err)
	}

	return &Results{
		Model:    &m,
		Run:      run,
		Routes:   routes,
		Warnings: warnings,
	}, nil
}

func nullString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nullPositiveInt(n int) *int {
	if n < 1 {
		return nil
	}
	return &n
}

func marshalJSONMap(m map[string]string) ([]byte, error) {
	if len(m) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}

func marshalJSONAnyMap(m map[string]any) ([]byte, error) {
	if len(m) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}
