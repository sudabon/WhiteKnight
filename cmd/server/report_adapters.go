package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/report"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/verify"
)

type reportFindingsAdapter struct {
	repo *verify.Repository
}

func (a *reportFindingsAdapter) Findings(ctx context.Context, projectID uuid.UUID) ([]report.FindingInput, error) {
	views, err := a.repo.ListFindings(ctx, projectID, nil)
	if err != nil {
		return nil, err
	}
	out := make([]report.FindingInput, 0, len(views))
	for _, fv := range views {
		if fv.Verdict == report.VerdictNotVulnerable {
			out = append(out, report.FindingInput{
				CandidateID:       fv.CandidateID,
				Class:             fv.Class,
				EndpointID:        fv.EndpointID,
				TentativeSeverity: fv.TentativeSeverity,
				Verdict:           fv.Verdict,
			})
			continue
		}

		findingID, parseErr := uuid.Parse(fv.ID)
		if parseErr != nil {
			return nil, fmt.Errorf("parse finding id %q: %w", fv.ID, parseErr)
		}
		detail, detErr := a.repo.GetFindingDetail(ctx, projectID, findingID)
		if detErr != nil {
			return nil, detErr
		}

		fi := report.FindingInput{
			CandidateID:       detail.CandidateID,
			Class:             detail.Class,
			EndpointID:        detail.EndpointID,
			TentativeSeverity: detail.TentativeSeverity,
			Verdict:           detail.Verdict,
			EvidenceAvailable: detail.DetailError == "",
			EvidenceError:     detail.DetailError,
		}
		if detail.SourceRef.File != "" {
			fi.Source = &report.SourceLocation{
				File: detail.SourceRef.File,
				Line: detail.SourceRef.Line,
			}
		}
		if detail.ReasonCode != nil {
			fi.ReasonCode = *detail.ReasonCode
		}
		if detail.Reasoning != nil {
			fi.Reasoning = *detail.Reasoning
		}
		if detail.LLMNote != nil {
			fi.LLMNote = &report.VerificationNoteInput{
				Origin: detail.LLMNote.Origin,
				Text:   detail.LLMNote.Text,
				Model:  detail.LLMNote.Model,
			}
		}

		if fi.EvidenceAvailable {
			fi.Exchanges = make([]report.ExchangeInput, 0, len(detail.Exchanges))
			for _, ev := range detail.Exchanges {
				exIn := report.ExchangeInput{
					Seq:          ev.Seq,
					PlanIndex:    ev.PlanIndex,
					AuthContext:  ev.AuthCtx,
					AuditEventID: ev.AuditExchangeID,
					StartedAt:    ev.StartedAt,
					DurationMS:   ev.DurationMS,
					ErrorKind:    ev.ErrorKind,
					DetailError:  ev.DetailError,
				}
				if ev.Request != nil {
					exIn.Request = &report.RawHTTPRequest{
						Method:        ev.Request.Method,
						URL:           ev.Request.URL,
						Headers:       mapToHTTPHeader(ev.Request.Headers),
						Body:          decodeStoredBody(ev.Request.Body, ev.Request.BodyEncoding),
						BodyTruncated: ev.Request.BodyTruncated,
					}
				}
				if ev.Response != nil {
					exIn.Response = &report.RawHTTPResponse{
						Status:        ev.Response.Status,
						Headers:       mapToHTTPHeader(ev.Response.Headers),
						Body:          decodeStoredBody(ev.Response.Body, ev.Response.BodyEncoding),
						BodyTruncated: ev.Response.BodyTruncated,
					}
				}
				fi.Exchanges = append(fi.Exchanges, exIn)
			}
		}
		out = append(out, fi)
	}
	return out, nil
}

func mapToHTTPHeader(m map[string][]string) http.Header {
	if len(m) == 0 {
		return nil
	}
	h := make(http.Header, len(m))
	for k, vals := range m {
		cp := make([]string, len(vals))
		copy(cp, vals)
		h[k] = cp
	}
	return h
}

func decodeStoredBody(body, encoding string) []byte {
	if body == "" {
		return nil
	}
	if encoding == report.BodyEncodingBase64 {
		decoded, err := base64.StdEncoding.DecodeString(body)
		if err == nil {
			return decoded
		}
	}
	return []byte(body)
}

type reportStatusAdapter struct {
	pool          *pgxpool.Pool
	planRepo      *plan.Repository
	approvalRepo  *approval.Repository
	candidateRepo *investigation.CandidateRepository
}

func (a *reportStatusAdapter) CandidateStatuses(ctx context.Context, projectID uuid.UUID) (map[string]report.CandidateStatusInput, error) {
	plans, err := a.planRepo.ListMapByProject(ctx, a.pool, projectID)
	if err != nil {
		return nil, err
	}
	approvals, err := a.approvalRepo.ListActiveMapByProject(ctx, a.pool, projectID)
	if err != nil {
		return nil, err
	}
	cands, err := a.candidateRepo.Candidates(ctx, projectID)
	if err != nil {
		return nil, err
	}

	out := make(map[string]report.CandidateStatusInput, max(len(plans), len(cands)))
	for cid, pl := range plans {
		_, approved := approvals[cid]
		notes := make([]string, len(pl.Requests))
		for i, r := range pl.Requests {
			notes[i] = r.Note
		}
		out[cid] = report.CandidateStatusInput{
			CandidateID:         cid,
			Approved:            approved,
			Approvable:          pl.Approvable,
			UnapprovableCode:    pl.UnapprovableCode,
			UnapprovableMessage: pl.UnapprovableMessage,
			PlanNotes:           notes,
		}
	}
	for _, cand := range cands {
		if _, exists := out[cand.ID]; !exists {
			_, approved := approvals[cand.ID]
			out[cand.ID] = report.CandidateStatusInput{
				CandidateID:         cand.ID,
				Approved:            approved,
				Approvable:          false,
				UnapprovableCode:    plan.ReasonNotPlanned,
				UnapprovableMessage: "verification plan was not generated before investigation ended",
			}
		}
	}
	return out, nil
}

type reportInvestigationAdapter struct {
	staticRepo    *static.Repository
	candidateRepo *investigation.CandidateRepository
}

func (a *reportInvestigationAdapter) Investigation(ctx context.Context, projectID uuid.UUID) (*report.InvestigationInput, error) {
	out := &report.InvestigationInput{}

	res, err := a.staticRepo.Results(ctx, projectID)
	if err != nil && !errors.Is(err, static.ErrNotFound) {
		return nil, err
	}
	if res != nil {
		if res.Model != nil {
			out.Endpoints = make([]report.EndpointInput, 0, len(res.Model.Endpoints))
			for _, ep := range res.Model.Endpoints {
				var handler *report.SourceLocation
				if ep.Handler != nil {
					handler = &report.SourceLocation{File: ep.Handler.File, Line: ep.Handler.Line}
				}
				out.Endpoints = append(out.Endpoints, report.EndpointInput{
					ID:      ep.ID,
					Method:  ep.Method,
					Path:    ep.PathTemplate,
					Handler: handler,
				})
			}
			for _, w := range res.Model.Warnings {
				out.Warnings = append(out.Warnings, report.WarningInput{
					Code:    w.Code,
					Message: w.Message,
				})
			}
		}
		for _, w := range res.Warnings {
			out.Warnings = append(out.Warnings, report.WarningInput{
				Code:       w.Code,
				Message:    w.Message,
				File:       w.File,
				Line:       w.Line,
				EndpointID: w.EndpointID,
			})
		}
	}

	cands, err := a.candidateRepo.Candidates(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out.Candidates = make([]report.CandidateInput, 0, len(cands))
	for _, c := range cands {
		var src *report.SourceLocation
		if c.SourceRef != nil {
			src = &report.SourceLocation{File: c.SourceRef.File, Line: c.SourceRef.Line}
		}
		out.Candidates = append(out.Candidates, report.CandidateInput{
			ID:                c.ID,
			Class:             string(c.Class),
			EndpointID:        c.Endpoint.ID,
			Source:            src,
			Rationale:         c.Rationale,
			TentativeSeverity: string(c.Tentative),
		})
	}
	return out, nil
}

type reportAuthInfoAdapter struct {
	svc *authctx.Service
}

func (a *reportAuthInfoAdapter) AuthContextInfos(ctx context.Context, projectID uuid.UUID) ([]report.AuthContextInfoInput, error) {
	list, err := a.svc.List(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]report.AuthContextInfoInput, 0, len(list))
	for _, c := range list {
		out = append(out, report.AuthContextInfoInput{
			Name:    c.Name,
			Kind:    string(c.Kind),
			Headers: authctx.CredentialHeaders(c.Kind, c.HeaderName),
		})
	}
	return out, nil
}

func newReportCollector(application *app) *report.Collector {
	return report.NewCollector(report.CollectorDeps{
		Findings: &reportFindingsAdapter{repo: application.verifyRepo},
		Statuses: &reportStatusAdapter{
			pool:          application.pool,
			planRepo:      application.planRepo,
			approvalRepo:  application.approvalRepo,
			candidateRepo: application.candidateRepo,
		},
		Investigation: &reportInvestigationAdapter{
			staticRepo:    application.staticRepo,
			candidateRepo: application.candidateRepo,
		},
		AuthContexts: &reportAuthInfoAdapter{svc: application.authContexts},
		Secrets:      application.authContexts,
		MaxBodyBytes: application.cfg.Report.MaxBodyBytes,
	})
}
