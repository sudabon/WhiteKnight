package approval

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
)

// Warning sources reported in GET /projects/{id}/candidates.
const (
	WarningSourceNormalization  = "normalization"
	WarningSourceStaticAnalysis = "static_analysis"
	WarningSourceInvestigation  = "investigation"
)

// ErrProjectNotFound indicates the target project does not exist.
var ErrProjectNotFound = fmt.Errorf("%w: approval", project.ErrNotFound)

// ErrInvalidState indicates the project's current state does not permit the operation.
type ErrInvalidState struct {
	Current project.State
}

func (e *ErrInvalidState) Error() string {
	return fmt.Sprintf("operation not allowed while project is in state %q", e.Current)
}

// CandidatesResponse is the JSON body of GET /api/v1/projects/{id}/candidates.
type CandidatesResponse struct {
	ProjectID   uuid.UUID         `json:"project_id"`
	State       project.State     `json:"state"`
	Candidates  []CandidateItem   `json:"candidates"`
	Warnings    []WarningItem     `json:"warnings"`
	ObjectTypes []ObjectTypeEntry `json:"object_types"`
}

// CandidateItem represents one candidate with its dry-run plan and approval state.
type CandidateItem struct {
	ID                 string             `json:"id"`
	Class              model.VulnClass    `json:"class"`
	Endpoint           EndpointSummary    `json:"endpoint"`
	SourceRef          SourceRef          `json:"source_ref"`
	Rationale          string             `json:"rationale"`
	TentativeSeverity  model.Severity     `json:"tentative_severity"`
	Destructive        bool               `json:"destructive"`
	Approvable         bool               `json:"approvable"`
	UnapprovableReason *ReasonView        `json:"unapprovable_reason"`
	Plan               *PlanView          `json:"plan"`
	Approval           ApprovalStatusView `json:"approval"`
}

// EndpointSummary identifies the endpoint of a candidate.
type EndpointSummary struct {
	ID           string `json:"id"`
	Method       string `json:"method"`
	PathTemplate string `json:"path_template"`
}

// SourceRef identifies a source file and 1-based line number.
type SourceRef struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// ReasonView explains why a candidate is not approvable.
type ReasonView struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PlanView holds the rendered, masked dry-run plan for an approvable candidate.
type PlanView struct {
	BaseURL  string                 `json:"base_url"`
	PlanHash string                 `json:"plan_hash"`
	Requests []plan.RenderedRequest `json:"requests"`
}

// ApprovalStatusView describes the current approval status of a candidate.
type ApprovalStatusView struct {
	Status               string             `json:"status"`
	ApprovedBy           *string            `json:"approved_by"`
	ApprovedAt           *project.Timestamp `json:"approved_at"`
	PlanHash             *string            `json:"plan_hash"`
	Via                  *string            `json:"via"`
	DestructiveConfirmed *bool              `json:"destructive_confirmed"`
}

// WarningItem is a single investigation warning entry returned with candidates.
type WarningItem struct {
	Code       string     `json:"code"`
	Message    string     `json:"message"`
	Source     string     `json:"source"`
	SourceRef  *SourceRef `json:"source_ref"`
	EndpointID *string    `json:"endpoint_id"`
}

// ObjectTypeEntry summarizes a normalized object type and which auth contexts
// provide known ID hints for it.
type ObjectTypeEntry struct {
	Kind         string                   `json:"kind"`
	IDField      string                   `json:"id_field"`
	IDParams     []model.EndpointParamRef `json:"id_params"`
	OwnerFields  []string                 `json:"owner_fields"`
	TenantFields []string                 `json:"tenant_fields"`
	Confidence   string                   `json:"confidence"`
	HintedBy     []string                 `json:"hinted_by"`
}

// ViewBuilder reads a consistent REPEATABLE READ snapshot of a project's
// candidates, plans, approvals, canonical model, warnings, and auth hints.
type ViewBuilder struct {
	pool          *pgxpool.Pool
	planRepo      *plan.Repository
	approvalRepo  *Repository
	authSource    plan.AuthInfoSource
	masker        *mask.Masker
	registrations map[model.VulnClass]checks.Registration
}

// NewViewBuilder constructs a ViewBuilder.
func NewViewBuilder(
	pool *pgxpool.Pool,
	planRepo *plan.Repository,
	approvalRepo *Repository,
	authSource plan.AuthInfoSource,
	masker *mask.Masker,
	registry *checks.Registry,
) *ViewBuilder {
	regs := make(map[model.VulnClass]checks.Registration)
	if registry != nil {
		for _, r := range registry.List() {
			regs[r.Class] = r
		}
	}
	return &ViewBuilder{
		pool:          pool,
		planRepo:      planRepo,
		approvalRepo:  approvalRepo,
		authSource:    authSource,
		masker:        masker,
		registrations: regs,
	}
}

// Build loads and renders the candidate view for projectID inside a single
// REPEATABLE READ read-only transaction.
func (v *ViewBuilder) Build(ctx context.Context, projectID uuid.UUID) (*CandidatesResponse, error) {
	tx, err := v.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("approval: begin repeatable read tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	var stateStr string
	if qErr := tx.QueryRow(ctx, `SELECT state FROM projects WHERE id = $1`, projectID).Scan(&stateStr); qErr != nil {
		if errors.Is(qErr, pgx.ErrNoRows) {
			return nil, ErrProjectNotFound
		}
		return nil, fmt.Errorf("approval: load project state: %w", qErr)
	}
	state := project.State(stateStr)
	if state == project.StateCreated || state == project.StateInvestigating {
		return nil, &ErrInvalidState{Current: state}
	}

	cands, err := loadOrderedCandidates(ctx, tx, projectID)
	if err != nil {
		return nil, err
	}

	plansByID, err := v.planRepo.ListMapByProject(ctx, tx, projectID)
	if err != nil {
		return nil, err
	}

	approvalStates, err := v.approvalRepo.ListStatesByProject(ctx, tx, projectID)
	if err != nil {
		return nil, err
	}

	canonicalModel, err := loadCanonicalModelTx(ctx, tx, projectID)
	if err != nil {
		return nil, err
	}

	invWarnings, err := loadInvestigationWarningsTx(ctx, tx, projectID)
	if err != nil {
		return nil, err
	}

	authInfos, err := v.authSource.PlanningInfo(ctx, tx, projectID)
	if err != nil {
		return nil, fmt.Errorf("approval: load auth planning info: %w", err)
	}

	if commitErr := tx.Commit(ctx); commitErr != nil {
		return nil, fmt.Errorf("approval: commit read tx: %w", commitErr)
	}

	// Obtain project masker (fail closed on secret source error).
	pm, err := v.masker.ForProject(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("approval: load project masker: %w", err)
	}

	// Assemble candidate items.
	candItems := make([]CandidateItem, 0, len(cands))
	for _, c := range cands {
		epSummary := buildEndpointSummary(c.Endpoint.ID, canonicalModel)
		item := CandidateItem{
			ID:                c.ID,
			Class:             c.Class,
			Endpoint:          epSummary,
			SourceRef:         SourceRef{File: c.SourceRef.File, Line: c.SourceRef.Line},
			Rationale:         c.Rationale,
			TentativeSeverity: c.Tentative,
			Approval:          buildApprovalStatusView(approvalStates[c.ID]),
		}

		if pl, hasPlan := plansByID[c.ID]; hasPlan {
			item.Destructive = pl.Destructive
			item.Approvable = pl.Approvable
			if pl.Approvable {
				item.Plan = &PlanView{
					BaseURL:  pl.BaseURL,
					PlanHash: pl.PlanHash,
					Requests: plan.Render(pm, pl.Requests, pl.Credentials),
				}
			} else {
				item.UnapprovableReason = &ReasonView{
					Code:    pl.UnapprovableCode,
					Message: pl.UnapprovableMessage,
				}
			}
		} else {
			if reg, ok := v.registrations[c.Class]; ok {
				item.Destructive = reg.Destructive
			}
			item.Approvable = false
			item.UnapprovableReason = &ReasonView{
				Code:    plan.ReasonNotPlanned,
				Message: "verification plan was not generated before investigation ended",
			}
		}

		candItems = append(candItems, item)
	}

	// Assemble warnings in source order: normalization -> static_analysis -> investigation.
	warnings := make([]WarningItem, 0)
	if canonicalModel != nil {
		for _, w := range canonicalModel.Warnings {
			warnings = append(warnings, WarningItem{
				Code:    w.Code,
				Message: w.Message,
				Source:  WarningSourceNormalization,
			})
		}
	}
	var investigationWarnings []WarningItem
	for _, w := range invWarnings {
		var srcRef *SourceRef
		if w.File != "" && w.Line >= 1 {
			srcRef = &SourceRef{File: w.File, Line: w.Line}
		}
		var epPtr *string
		if w.EndpointID != "" {
			ep := w.EndpointID
			epPtr = &ep
		}
		if w.Code == static.WarnCandidateRejected {
			investigationWarnings = append(investigationWarnings, WarningItem{
				Code:       w.Code,
				Message:    w.Message,
				Source:     WarningSourceInvestigation,
				SourceRef:  srcRef,
				EndpointID: epPtr,
			})
		} else {
			warnings = append(warnings, WarningItem{
				Code:       w.Code,
				Message:    w.Message,
				Source:     WarningSourceStaticAnalysis,
				SourceRef:  srcRef,
				EndpointID: epPtr,
			})
		}
	}
	warnings = append(warnings, investigationWarnings...)

	// Assemble object_types sorted by kind ascending, with hinted_by sorted ascending.
	hintedByKind := make(map[string][]string)
	for _, info := range authInfos {
		for kind, ids := range info.Info.KnownObjectIDs {
			if len(ids) > 0 {
				hintedByKind[kind] = append(hintedByKind[kind], info.Info.Name)
			}
		}
	}
	for kind := range hintedByKind {
		slices.Sort(hintedByKind[kind])
	}

	objectTypes := make([]ObjectTypeEntry, 0)
	if canonicalModel != nil && len(canonicalModel.Objects) > 0 {
		objs := slices.Clone(canonicalModel.Objects)
		slices.SortFunc(objs, func(a, b model.ObjectType) int {
			return cmp.Compare(a.Kind, b.Kind)
		})
		for _, obj := range objs {
			idParams := obj.IDParams
			if idParams == nil {
				idParams = []model.EndpointParamRef{}
			}
			ownerFields := obj.OwnerFields
			if ownerFields == nil {
				ownerFields = []string{}
			}
			tenantFields := obj.TenantFields
			if tenantFields == nil {
				tenantFields = []string{}
			}
			hinted := hintedByKind[obj.Kind]
			if hinted == nil {
				hinted = []string{}
			}
			objectTypes = append(objectTypes, ObjectTypeEntry{
				Kind:         obj.Kind,
				IDField:      obj.IDField,
				IDParams:     idParams,
				OwnerFields:  ownerFields,
				TenantFields: tenantFields,
				Confidence:   obj.Confidence,
				HintedBy:     hinted,
			})
		}
	}

	return &CandidatesResponse{
		ProjectID:   projectID,
		State:       state,
		Candidates:  candItems,
		Warnings:    warnings,
		ObjectTypes: objectTypes,
	}, nil
}

func buildEndpointSummary(endpointID string, m *model.CanonicalModel) EndpointSummary {
	if m != nil {
		if ep, ok := m.EndpointByID(endpointID); ok {
			return EndpointSummary{
				ID:           ep.ID,
				Method:       ep.Method,
				PathTemplate: ep.PathTemplate,
			}
		}
	}
	method, pathTmpl, _ := strings.Cut(endpointID, " ")
	return EndpointSummary{
		ID:           endpointID,
		Method:       method,
		PathTemplate: pathTmpl,
	}
}

func buildApprovalStatusView(st CandidateState) ApprovalStatusView {
	switch st.Status {
	case StatusApproved:
		if st.Active != nil {
			by := st.Active.ApprovedBy
			at := project.Timestamp(st.Active.ApprovedAt)
			ph := st.Active.PlanHash
			via := st.Active.Via
			dc := st.Active.DestructiveConfirmed
			return ApprovalStatusView{
				Status:               StatusApproved,
				ApprovedBy:           &by,
				ApprovedAt:           &at,
				PlanHash:             &ph,
				Via:                  &via,
				DestructiveConfirmed: &dc,
			}
		}
	case StatusInvalidated:
		return ApprovalStatusView{Status: StatusInvalidated}
	}
	return ApprovalStatusView{Status: StatusNone}
}

func loadOrderedCandidates(ctx context.Context, q DBTX, projectID uuid.UUID) ([]checks.Candidate, error) {
	rows, err := q.Query(ctx, `
		SELECT id, class, endpoint_id, source_file, source_line,
		       discriminator, rationale, tentative_severity, rule_ids
		FROM candidates
		WHERE project_id = $1
		ORDER BY class ASC, endpoint_id ASC, source_file ASC, source_line ASC, id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("approval: query candidates: %w", err)
	}
	defer rows.Close()

	out := make([]checks.Candidate, 0)
	for rows.Next() {
		var (
			id, classStr, epID, srcFile, disc, rationale, sevStr string
			srcLine                                              int
			ruleIDs                                              []string
		)
		if scanErr := rows.Scan(&id, &classStr, &epID, &srcFile, &srcLine, &disc, &rationale, &sevStr, &ruleIDs); scanErr != nil {
			return nil, fmt.Errorf("approval: scan candidate: %w", scanErr)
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
		return nil, fmt.Errorf("approval: iterate candidates: %w", err)
	}
	return out, nil
}

func loadCanonicalModelTx(ctx context.Context, q DBTX, projectID uuid.UUID) (*model.CanonicalModel, error) {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT model FROM investigation_models WHERE project_id = $1`, projectID).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("approval: load canonical model: %w", err)
	}
	var m model.CanonicalModel
	if uErr := json.Unmarshal(raw, &m); uErr != nil {
		return nil, fmt.Errorf("approval: unmarshal canonical model: %w", uErr)
	}
	return &m, nil
}

func loadInvestigationWarningsTx(ctx context.Context, q DBTX, projectID uuid.UUID) ([]static.Warning, error) {
	rows, err := q.Query(ctx, `
		SELECT code, message, file, line, endpoint_id
		FROM investigation_warnings
		WHERE project_id = $1
		ORDER BY id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("approval: load investigation warnings: %w", err)
	}
	defer rows.Close()

	out := make([]static.Warning, 0)
	for rows.Next() {
		var (
			w        static.Warning
			file, ep *string
			line     *int
		)
		if scanErr := rows.Scan(&w.Code, &w.Message, &file, &line, &ep); scanErr != nil {
			return nil, fmt.Errorf("approval: scan investigation warning: %w", scanErr)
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
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: iterate investigation warnings: %w", err)
	}
	return out, nil
}
