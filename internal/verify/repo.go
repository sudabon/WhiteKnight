package verify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
)

// Repository persists and reads verification runs, items, encrypted findings,
// and encrypted evidence exchanges. It provides no update or delete methods for
// findings (immutable evidence).
type Repository struct {
	pool     *pgxpool.Pool
	envelope *crypto.Envelope
	masker   *mask.Masker
}

// NewRepository creates a Repository backed by pool, envelope, and masker.
func NewRepository(pool *pgxpool.Pool, envelope *crypto.Envelope, masker *mask.Masker) *Repository {
	return &Repository{
		pool:     pool,
		envelope: envelope,
		masker:   masker,
	}
}

func findingAAD(id, projectID uuid.UUID) []byte {
	return []byte("finding:v1|" + id.String() + "|" + projectID.String())
}

func exchangeAAD(findingID uuid.UUID, seq int) []byte {
	return []byte("finding_exchange:v1|" + findingID.String() + "|" + strconv.Itoa(seq))
}

type storedFindingDetail struct {
	Reasoning string   `json:"reasoning"`
	LLMNote   *LLMNote `json:"llm_note,omitempty"`
}

type storedExchangeDetail struct {
	Request  ExchangeRequest   `json:"request"`
	Response *ExchangeResponse `json:"response,omitempty"`
}

// CreateRunTx inserts a verification_runs row and its snapshotted verification_items
// inside the caller's transaction tx.
func (r *Repository) CreateRunTx(ctx context.Context, tx pgx.Tx, run Run, items []Item) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO verification_runs (id, project_id, started_by, started_at)
		VALUES ($1, $2, $3, $4)`,
		run.ID, run.ProjectID, run.StartedBy, run.StartedAt.UTC().Truncate(time.Microsecond),
	); err != nil {
		return fmt.Errorf("verify: insert verification_run: %w", err)
	}

	for _, it := range items {
		status := it.Status
		if status == "" {
			status = ItemStatusPending
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO verification_items (run_id, candidate_id, ord, class, approved_plan_hash, status)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			run.ID, it.CandidateID, it.Ord, string(it.Class), it.ApprovedPlanHash, status,
		); err != nil {
			return fmt.Errorf("verify: insert verification_item %q: %w", it.CandidateID, err)
		}
	}
	return nil
}

// GetRunByID loads a verification run and its ordered snapshot items.
func (r *Repository) GetRunByID(ctx context.Context, runID uuid.UUID) (Run, []Item, error) {
	var run Run
	err := r.pool.QueryRow(ctx, `
		SELECT id, project_id, started_by, started_at, finished_at
		FROM verification_runs
		WHERE id = $1`,
		runID,
	).Scan(&run.ID, &run.ProjectID, &run.StartedBy, &run.StartedAt, &run.FinishedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Run{}, nil, ErrRunNotFound
		}
		return Run{}, nil, fmt.Errorf("verify: get run: %w", err)
	}
	run.StartedAt = run.StartedAt.UTC()
	if run.FinishedAt != nil {
		t := run.FinishedAt.UTC()
		run.FinishedAt = &t
	}

	rows, err := r.pool.Query(ctx, `
		SELECT run_id, candidate_id, ord, class, approved_plan_hash, status
		FROM verification_items
		WHERE run_id = $1
		ORDER BY ord ASC, candidate_id ASC`,
		runID,
	)
	if err != nil {
		return Run{}, nil, fmt.Errorf("verify: list run items: %w", err)
	}
	defer rows.Close()

	var items []Item
	for rows.Next() {
		var (
			it       Item
			classStr string
		)
		if scanErr := rows.Scan(&it.RunID, &it.CandidateID, &it.Ord, &classStr, &it.ApprovedPlanHash, &it.Status); scanErr != nil {
			return Run{}, nil, fmt.Errorf("verify: scan run item: %w", scanErr)
		}
		it.Class = model.VulnClass(classStr)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return Run{}, nil, fmt.Errorf("verify: iterate run items: %w", err)
	}
	return run, items, nil
}

// MarkRunFinished records finished_at on verification_runs.
func (r *Repository) MarkRunFinished(ctx context.Context, runID uuid.UUID, finishedAt time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE verification_runs
		SET finished_at = $2
		WHERE id = $1`,
		runID, finishedAt.UTC().Truncate(time.Microsecond),
	)
	if err != nil {
		return fmt.Errorf("verify: mark run finished: %w", err)
	}
	return nil
}

// SaveFinding masks and encrypts rec and its evidence exchanges, then persists
// them in a single transaction after locking the project row and confirming
// state == verifying. If the project is no longer verifying (e.g. cancelled),
// nothing is written and (false, nil) is returned.
func (r *Repository) SaveFinding(ctx context.Context, rec FindingRecord) (bool, error) {
	if r.pool == nil || r.envelope == nil || r.masker == nil {
		return false, errors.New("verify: repository is not initialized")
	}
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}

	pm, err := r.masker.ForProject(ctx, rec.ProjectID)
	if err != nil {
		return false, fmt.Errorf("verify: build masker: %w", err)
	}

	detail := storedFindingDetail{
		Reasoning: pm.String(rec.Reasoning),
	}
	if rec.LLMNote != nil {
		detail.LLMNote = &LLMNote{
			Origin: rec.LLMNote.Origin,
			Text:   pm.String(rec.LLMNote.Text),
			Model:  rec.LLMNote.Model,
		}
		if detail.LLMNote.Origin == "" {
			detail.LLMNote.Origin = "llm"
		}
	}

	detailJSON, err := json.Marshal(detail)
	if err != nil {
		return false, fmt.Errorf("verify: marshal finding detail: %w", err)
	}
	findingCipher, err := r.envelope.Seal(detailJSON, findingAAD(rec.ID, rec.ProjectID))
	if err != nil {
		return false, fmt.Errorf("verify: encrypt finding detail: %w", err)
	}
	findingKeyID, err := crypto.EnvelopeKeyID(findingCipher)
	if err != nil {
		return false, fmt.Errorf("verify: read finding key id: %w", err)
	}

	type sealedExchange struct {
		rec    ExchangeRecord
		cipher []byte
		keyID  string
	}
	sealed := make([]sealedExchange, 0, len(rec.Exchanges))
	for _, ex := range rec.Exchanges {
		exDetail := buildStoredExchangeDetail(pm, ex)
		exJSON, mErr := json.Marshal(exDetail)
		if mErr != nil {
			return false, fmt.Errorf("verify: marshal exchange %d detail: %w", ex.Seq, mErr)
		}
		exCipher, sErr := r.envelope.Seal(exJSON, exchangeAAD(rec.ID, ex.Seq))
		if sErr != nil {
			return false, fmt.Errorf("verify: encrypt exchange %d detail: %w", ex.Seq, sErr)
		}
		exKeyID, kErr := crypto.EnvelopeKeyID(exCipher)
		if kErr != nil {
			return false, fmt.Errorf("verify: read exchange %d key id: %w", ex.Seq, kErr)
		}
		sealed = append(sealed, sealedExchange{rec: ex, cipher: exCipher, keyID: exKeyID})
	}

	saved := false
	err = db.WithTx(ctx, r.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var state string
		if qErr := tx.QueryRow(txCtx, `SELECT state FROM projects WHERE id = $1 FOR UPDATE`, rec.ProjectID).Scan(&state); qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return project.ErrNotFound
			}
			return fmt.Errorf("verify: lock project state: %w", qErr)
		}
		if state != string(project.StateVerifying) {
			return nil
		}

		if _, execErr := tx.Exec(txCtx, `
			INSERT INTO findings (
				id, project_id, run_id, candidate_id, class, endpoint_id,
				source_file, source_line, tentative_severity, destructive,
				verdict, reason_code, plan_hash, exchange_count,
				started_at, finished_at, detail_ciphertext, detail_key_id
			) VALUES (
				$1, $2, $3, $4, $5, $6,
				$7, $8, $9, $10,
				$11, $12, $13, $14,
				$15, $16, $17, $18
			)`,
			rec.ID, rec.ProjectID, rec.RunID, rec.CandidateID, string(rec.Class), rec.EndpointID,
			rec.SourceRef.File, rec.SourceRef.Line, string(rec.TentativeSeverity), rec.Destructive,
			rec.Verdict.String(), rec.ReasonCode, rec.PlanHash, len(sealed),
			rec.StartedAt.UTC().Truncate(time.Microsecond), rec.FinishedAt.UTC().Truncate(time.Microsecond),
			findingCipher, findingKeyID,
		); execErr != nil {
			return fmt.Errorf("verify: insert finding: %w", execErr)
		}

		for _, item := range sealed {
			ex := item.rec
			var statusPtr *int
			if ex.HasResponse {
				st := ex.Status
				statusPtr = &st
			}
			if _, execErr := tx.Exec(txCtx, `
				INSERT INTO finding_exchanges (
					finding_id, seq, plan_index, auth_ctx, audit_exchange_id,
					started_at, duration_ms, network_duration_ms,
					status, error_kind, detail_ciphertext, detail_key_id
				) VALUES (
					$1, $2, $3, $4, $5,
					$6, $7, $8,
					$9, $10, $11, $12
				)`,
				rec.ID, ex.Seq, ex.PlanIndex, ex.AuthCtx, ex.AuditExchangeID,
				ex.StartedAt.UTC().Truncate(time.Microsecond), ex.DurationMS, ex.NetworkDurationMS,
				statusPtr, ex.ErrorKind, item.cipher, item.keyID,
			); execErr != nil {
				return fmt.Errorf("verify: insert finding_exchange %d: %w", ex.Seq, execErr)
			}
		}

		if _, execErr := tx.Exec(txCtx, `
			UPDATE verification_items
			SET status = $3
			WHERE run_id = $1 AND candidate_id = $2`,
			rec.RunID, rec.CandidateID, ItemStatusDone,
		); execErr != nil {
			return fmt.Errorf("verify: mark verification_item done: %w", execErr)
		}

		saved = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return saved, nil
}

// Progress returns total and completed candidate counts for projectID's run.
func (r *Repository) Progress(ctx context.Context, projectID uuid.UUID) (Progress, error) {
	var p Progress
	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(vi.candidate_id)::int,
			COUNT(vi.candidate_id) FILTER (WHERE vi.status = 'done')::int
		FROM verification_runs vr
		LEFT JOIN verification_items vi ON vi.run_id = vr.id
		WHERE vr.project_id = $1`,
		projectID,
	).Scan(&p.Total, &p.Completed)
	if err != nil {
		return Progress{}, fmt.Errorf("verify: query progress: %w", err)
	}
	return p, nil
}

// Summary returns counts of persisted findings grouped by verdict for projectID.
func (r *Repository) Summary(ctx context.Context, projectID uuid.UUID) (Summary, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT verdict, COUNT(*)::int
		FROM findings
		WHERE project_id = $1
		GROUP BY verdict`,
		projectID,
	)
	if err != nil {
		return Summary{}, fmt.Errorf("verify: query summary: %w", err)
	}
	defer rows.Close()

	var s Summary
	for rows.Next() {
		var (
			verdict string
			count   int
		)
		if scanErr := rows.Scan(&verdict, &count); scanErr != nil {
			return Summary{}, fmt.Errorf("verify: scan summary: %w", scanErr)
		}
		switch verdict {
		case "vulnerable":
			s.Vulnerable = count
		case "not_vulnerable":
			s.NotVulnerable = count
		case "inconclusive":
			s.Inconclusive = count
		}
	}
	if err := rows.Err(); err != nil {
		return Summary{}, fmt.Errorf("verify: iterate summary: %w", err)
	}
	return s, nil
}

// ListFindings returns findings for projectID ordered by candidate_id ascending,
// optionally filtered by verdicts. Decrypted details are re-masked with the
// project's current secrets; rows whose details fail decryption are returned
// with detail_error="decryption_failed" without failing the whole list.
func (r *Repository) ListFindings(ctx context.Context, projectID uuid.UUID, verdicts []string) ([]FindingView, error) {
	pm, err := r.masker.ForProject(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("verify: build masker: %w", err)
	}

	var rows pgx.Rows
	if len(verdicts) > 0 {
		rows, err = r.pool.Query(ctx, `
			SELECT
				id, candidate_id, class, endpoint_id, source_file, source_line,
				tentative_severity, destructive, verdict, reason_code, plan_hash,
				exchange_count, started_at, finished_at, detail_ciphertext
			FROM findings
			WHERE project_id = $1 AND verdict = ANY($2)
			ORDER BY candidate_id ASC`,
			projectID, verdicts,
		)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT
				id, candidate_id, class, endpoint_id, source_file, source_line,
				tentative_severity, destructive, verdict, reason_code, plan_hash,
				exchange_count, started_at, finished_at, detail_ciphertext
			FROM findings
			WHERE project_id = $1
			ORDER BY candidate_id ASC`,
			projectID,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("verify: list findings: %w", err)
	}
	defer rows.Close()

	out := make([]FindingView, 0)
	for rows.Next() {
		v, scanErr := r.scanFindingView(rows, projectID, pm)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("verify: iterate findings: %w", err)
	}
	return out, nil
}

// GetFindingDetail returns one finding with all its evidence exchanges ordered
// by seq ascending, re-masked with the project's current secrets.
func (r *Repository) GetFindingDetail(ctx context.Context, projectID, findingID uuid.UUID) (*FindingDetailView, error) {
	pm, err := r.masker.ForProject(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("verify: build masker: %w", err)
	}

	row := r.pool.QueryRow(ctx, `
		SELECT
			id, candidate_id, class, endpoint_id, source_file, source_line,
			tentative_severity, destructive, verdict, reason_code, plan_hash,
			exchange_count, started_at, finished_at, detail_ciphertext
		FROM findings
		WHERE id = $1 AND project_id = $2`,
		findingID, projectID,
	)
	fv, err := r.scanFindingView(row, projectID, pm)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}

	rows, err := r.pool.Query(ctx, `
		SELECT
			seq, plan_index, auth_ctx, audit_exchange_id,
			started_at, duration_ms, network_duration_ms,
			error_kind, detail_ciphertext
		FROM finding_exchanges
		WHERE finding_id = $1
		ORDER BY seq ASC`,
		findingID,
	)
	if err != nil {
		return nil, fmt.Errorf("verify: list finding exchanges: %w", err)
	}
	defer rows.Close()

	exchanges := make([]ExchangeView, 0, fv.ExchangeCount)
	for rows.Next() {
		var (
			ev         ExchangeView
			auditID    *uuid.UUID
			startedAt  time.Time
			ciphertext []byte
		)
		if scanErr := rows.Scan(
			&ev.Seq, &ev.PlanIndex, &ev.AuthCtx, &auditID,
			&startedAt, &ev.DurationMS, &ev.NetworkDurationMS,
			&ev.ErrorKind, &ciphertext,
		); scanErr != nil {
			return nil, fmt.Errorf("verify: scan finding exchange: %w", scanErr)
		}
		if auditID != nil {
			s := auditID.String()
			ev.AuditExchangeID = &s
		}
		ev.StartedAt = project.Timestamp(startedAt.UTC())

		plain, decErr := r.envelope.Open(ciphertext, exchangeAAD(findingID, ev.Seq))
		if decErr != nil {
			ev.DetailError = DecryptionFailed
		} else {
			var detail storedExchangeDetail
			if uErr := json.Unmarshal(plain, &detail); uErr != nil {
				ev.DetailError = DecryptionFailed
			} else {
				req := remaskExchangeRequest(pm, detail.Request)
				ev.Request = &req
				if detail.Response != nil {
					resp := remaskExchangeResponse(pm, *detail.Response)
					ev.Response = &resp
				}
			}
		}
		exchanges = append(exchanges, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("verify: iterate finding exchanges: %w", err)
	}

	return &FindingDetailView{
		FindingView: fv,
		Exchanges:   exchanges,
	}, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (r *Repository) scanFindingView(row rowScanner, projectID uuid.UUID, pm *mask.ProjectMasker) (FindingView, error) {
	var (
		id         uuid.UUID
		v          FindingView
		startedAt  time.Time
		finishedAt time.Time
		ciphertext []byte
	)
	if err := row.Scan(
		&id, &v.CandidateID, &v.Class, &v.EndpointID, &v.SourceRef.File, &v.SourceRef.Line,
		&v.TentativeSeverity, &v.Destructive, &v.Verdict, &v.ReasonCode, &v.PlanHash,
		&v.ExchangeCount, &startedAt, &finishedAt, &ciphertext,
	); err != nil {
		return FindingView{}, err
	}
	v.ID = id.String()
	v.StartedAt = project.Timestamp(startedAt.UTC())
	v.FinishedAt = project.Timestamp(finishedAt.UTC())

	plain, decErr := r.envelope.Open(ciphertext, findingAAD(id, projectID))
	if decErr != nil {
		v.DetailError = DecryptionFailed
		return v, nil
	}
	var detail storedFindingDetail
	if uErr := json.Unmarshal(plain, &detail); uErr != nil {
		v.DetailError = DecryptionFailed
		return v, nil
	}
	reasoning := pm.String(detail.Reasoning)
	v.Reasoning = &reasoning
	if detail.LLMNote != nil {
		origin := detail.LLMNote.Origin
		if origin == "" {
			origin = "llm"
		}
		v.LLMNote = &LLMNote{
			Origin: origin,
			Text:   pm.String(detail.LLMNote.Text),
			Model:  detail.LLMNote.Model,
		}
	}
	return v, nil
}

func buildStoredExchangeDetail(pm *mask.ProjectMasker, ex ExchangeRecord) storedExchangeDetail {
	reqBody, reqEnc, reqTrunc := maskAndEncodeBody(pm, ex.RequestBody, false)
	out := storedExchangeDetail{
		Request: ExchangeRequest{
			Method:        ex.Method,
			URL:           pm.URL(ex.URL),
			Headers:       maskHeaderToMap(pm, ex.RequestHeaders),
			Body:          reqBody,
			BodyEncoding:  reqEnc,
			BodyTruncated: reqTrunc,
		},
	}
	if ex.HasResponse {
		respBody, respEnc, respTrunc := maskAndEncodeBody(pm, ex.ResponseBody, ex.ResponseTruncated)
		out.Response = &ExchangeResponse{
			Status:        ex.Status,
			Headers:       maskHeaderToMap(pm, ex.ResponseHeaders),
			Body:          respBody,
			BodyEncoding:  respEnc,
			BodyTruncated: respTrunc,
		}
	}
	return out
}

func maskAndEncodeBody(pm *mask.ProjectMasker, raw []byte, truncated bool) (string, string, bool) {
	masked := pm.Bytes(raw)
	if len(masked) > MaxEvidenceBodyBytes {
		masked = masked[:MaxEvidenceBodyBytes]
		truncated = true
	}
	text, enc := audit.EncodeBody(masked, truncated)
	return text, enc, truncated
}

func maskHeaderToMap(pm *mask.ProjectMasker, h http.Header) map[string][]string {
	if len(h) == 0 {
		return map[string][]string{}
	}
	masked := pm.Header(h)
	out := make(map[string][]string, len(masked))
	for k, vals := range masked {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func remaskHeaderMap(pm *mask.ProjectMasker, m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return map[string][]string{}
	}
	h := make(http.Header, len(m))
	for k, vals := range m {
		cp := make([]string, len(vals))
		copy(cp, vals)
		h[k] = cp
	}
	return maskHeaderToMap(pm, h)
}

func remaskBody(pm *mask.ProjectMasker, body, enc string, truncated bool) (string, string, bool) {
	raw := []byte(body)
	if enc == "base64" {
		if decoded, err := base64.StdEncoding.DecodeString(body); err == nil {
			raw = decoded
		}
	}
	return maskAndEncodeBody(pm, raw, truncated)
}

func remaskExchangeRequest(pm *mask.ProjectMasker, req ExchangeRequest) ExchangeRequest {
	body, enc, trunc := remaskBody(pm, req.Body, req.BodyEncoding, req.BodyTruncated)
	return ExchangeRequest{
		Method:        req.Method,
		URL:           pm.URL(req.URL),
		Headers:       remaskHeaderMap(pm, req.Headers),
		Body:          body,
		BodyEncoding:  enc,
		BodyTruncated: trunc,
	}
}

func remaskExchangeResponse(pm *mask.ProjectMasker, resp ExchangeResponse) ExchangeResponse {
	body, enc, trunc := remaskBody(pm, resp.Body, resp.BodyEncoding, resp.BodyTruncated)
	return ExchangeResponse{
		Status:        resp.Status,
		Headers:       remaskHeaderMap(pm, resp.Headers),
		Body:          body,
		BodyEncoding:  enc,
		BodyTruncated: trunc,
	}
}
