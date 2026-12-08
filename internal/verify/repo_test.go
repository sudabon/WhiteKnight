package verify_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/verify"
)

type dynamicSecretSource struct {
	mu      sync.Mutex
	secrets map[uuid.UUID][]string
}

func newDynamicSecretSource() *dynamicSecretSource {
	return &dynamicSecretSource{secrets: make(map[uuid.UUID][]string)}
}

func (s *dynamicSecretSource) Set(projectID uuid.UUID, secrets ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[projectID] = append([]string(nil), secrets...)
}

func (s *dynamicSecretSource) Secrets(_ context.Context, projectID uuid.UUID) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.secrets[projectID]...), nil
}

func transitionProjectToVerifying(t *testing.T, svc *project.Service, projectID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	for _, st := range []project.State{project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying} {
		if _, err := svc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID,
			To:        st,
			Actor:     "op-1",
		}); err != nil {
			t.Fatalf("transition to %s: %v", st, err)
		}
	}
}

func TestFindingRepo_Save(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	env := newTestEnvelope(t)
	secrets := newDynamicSecretSource()
	masker := mask.New(secrets)
	repo := verify.NewRepository(pool, env, masker)

	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "bola", "GET /orders/{id}")
	transitionProjectToVerifying(t, projectSvc, projectID)

	secrets.Set(projectID, "tok-userB-001")

	runID := uuid.New()
	now := time.Now().UTC()
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		return repo.CreateRunTx(txCtx, tx, verify.Run{
			ID:        runID,
			ProjectID: projectID,
			StartedBy: "op-1",
			StartedAt: now,
		}, []verify.Item{{
			RunID:            runID,
			CandidateID:      "c-1",
			Ord:              0,
			Class:            model.VulnClass("bola"),
			ApprovedPlanHash: "hash-1",
		}})
	})
	if err != nil {
		t.Fatalf("CreateRunTx: %v", err)
	}

	marker := "UNIQUE_PLAINTEXT_MARKER_987654"
	planIdx := 0
	auditID := uuid.New()
	netMS := int64(42)
	bigBody := append([]byte(marker+" tok-userB-001 "), bytes.Repeat([]byte("A"), verify.MaxEvidenceBodyBytes+100)...)
	findingID := uuid.New()

	saved, err := repo.SaveFinding(ctx, verify.FindingRecord{
		ID:                findingID,
		ProjectID:         projectID,
		RunID:             runID,
		CandidateID:       "c-1",
		Class:             model.VulnClass("bola"),
		EndpointID:        "GET /orders/{id}",
		SourceRef:         verify.SourceRef{File: "app.go", Line: 10},
		TentativeSeverity: model.SeverityHigh,
		Destructive:       false,
		Verdict:           checks.VerdictVulnerable,
		Reasoning:         "detected with " + marker + " and tok-userB-001",
		PlanHash:          "hash-1",
		StartedAt:         now,
		FinishedAt:        now.Add(time.Second),
		Exchanges: []verify.ExchangeRecord{{
			Seq:               1,
			PlanIndex:         &planIdx,
			AuthCtx:           "userA",
			AuditExchangeID:   &auditID,
			Method:            http.MethodGet,
			URL:               "https://api.example.com/orders/1",
			RequestHeaders:    http.Header{"X-Test": []string{"1"}},
			HasResponse:       true,
			Status:            http.StatusOK,
			ResponseHeaders:   http.Header{"Content-Type": []string{"text/plain"}},
			ResponseBody:      bigBody,
			StartedAt:         now,
			DurationMS:        50,
			NetworkDurationMS: &netMS,
		}},
	})
	if err != nil || !saved {
		t.Fatalf("SaveFinding = (%t, %v), want (true, nil)", saved, err)
	}

	// 1. Raw database columns must never contain the marker string in plaintext.
	var fCipher []byte
	if qErr := pool.QueryRow(ctx, `SELECT detail_ciphertext FROM findings WHERE id = $1`, findingID).Scan(&fCipher); qErr != nil {
		t.Fatalf("query findings ciphertext: %v", qErr)
	}
	if bytes.Contains(fCipher, []byte(marker)) || bytes.Contains(fCipher, []byte("tok-userB-001")) {
		t.Fatal("plaintext marker or secret found in findings.detail_ciphertext")
	}

	var exCipher []byte
	if qErr := pool.QueryRow(ctx, `SELECT detail_ciphertext FROM finding_exchanges WHERE finding_id = $1 AND seq = 1`, findingID).Scan(&exCipher); qErr != nil {
		t.Fatalf("query finding_exchanges ciphertext: %v", qErr)
	}
	if bytes.Contains(exCipher, []byte(marker)) || bytes.Contains(exCipher, []byte("tok-userB-001")) {
		t.Fatal("plaintext marker or secret found in finding_exchanges.detail_ciphertext")
	}

	// 2. Reading back shows registered secret masked as **** and body truncated at 64 KiB.
	detail, err := repo.GetFindingDetail(ctx, projectID, findingID)
	if err != nil {
		t.Fatalf("GetFindingDetail: %v", err)
	}
	if detail.Reasoning == nil || strings.Contains(*detail.Reasoning, "tok-userB-001") || !strings.Contains(*detail.Reasoning, "****") {
		t.Fatalf("unexpected masked reasoning: %v", detail.Reasoning)
	}
	if len(detail.Exchanges) != 1 || detail.Exchanges[0].Response == nil {
		t.Fatalf("unexpected exchanges: %+v", detail.Exchanges)
	}
	resp := detail.Exchanges[0].Response
	if strings.Contains(resp.Body, "tok-userB-001") || !strings.Contains(resp.Body, "****") {
		t.Fatalf("expected secret masked in response body, got prefix %q", resp.Body[:min(len(resp.Body), 80)])
	}
	if !resp.BodyTruncated || len(resp.Body) > verify.MaxEvidenceBodyBytes {
		t.Fatalf("expected BodyTruncated=true and len<=64KiB, got truncated=%t len=%d", resp.BodyTruncated, len(resp.Body))
	}

	// 3. Cancelled project must NOT persist findings.
	projectID2 := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID2, "c-2", "bola", "GET /orders/{id}")
	transitionProjectToVerifying(t, projectSvc, projectID2)
	runID2 := uuid.New()
	err = db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		return repo.CreateRunTx(txCtx, tx, verify.Run{
			ID:        runID2,
			ProjectID: projectID2,
			StartedBy: "op-1",
			StartedAt: now,
		}, []verify.Item{{
			RunID:            runID2,
			CandidateID:      "c-2",
			Ord:              0,
			Class:            model.VulnClass("bola"),
			ApprovedPlanHash: "hash-2",
		}})
	})
	if err != nil {
		t.Fatalf("CreateRunTx project2: %v", err)
	}
	if _, cancelErr := projectSvc.Cancel(ctx, projectID2, "op-1"); cancelErr != nil {
		t.Fatalf("Cancel: %v", cancelErr)
	}

	saved2, err := repo.SaveFinding(ctx, verify.FindingRecord{
		ID:                uuid.New(),
		ProjectID:         projectID2,
		RunID:             runID2,
		CandidateID:       "c-2",
		Class:             model.VulnClass("bola"),
		EndpointID:        "GET /orders/{id}",
		SourceRef:         verify.SourceRef{File: "app.go", Line: 10},
		TentativeSeverity: model.SeverityHigh,
		Verdict:           checks.VerdictNotVulnerable,
		Reasoning:         "should not save",
		PlanHash:          "hash-2",
		StartedAt:         now,
		FinishedAt:        now,
	})
	if err != nil {
		t.Fatalf("SaveFinding on cancelled project unexpected err: %v", err)
	}
	if saved2 {
		t.Fatal("expected SaveFinding on cancelled project to return saved=false")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM findings WHERE project_id = $1`, projectID2).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected 0 findings for cancelled project, got %d", count)
	}
}

func TestFindingRepo_Read(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	env := newTestEnvelope(t)
	secrets := newDynamicSecretSource()
	masker := mask.New(secrets)
	repo := verify.NewRepository(pool, env, masker)

	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "bola", "GET /orders/1")
	seedCandidate(t, pool, projectID, "c-2", "sqli", "GET /search")
	transitionProjectToVerifying(t, projectSvc, projectID)

	runID := uuid.New()
	now := time.Now().UTC()
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		return repo.CreateRunTx(txCtx, tx, verify.Run{
			ID:        runID,
			ProjectID: projectID,
			StartedBy: "op-1",
			StartedAt: now,
		}, []verify.Item{
			{RunID: runID, CandidateID: "c-1", Ord: 0, Class: model.VulnClass("bola"), ApprovedPlanHash: "h1"},
			{RunID: runID, CandidateID: "c-2", Ord: 1, Class: model.VulnClass("sqli"), ApprovedPlanHash: "h2"},
		})
	})
	if err != nil {
		t.Fatalf("CreateRunTx: %v", err)
	}

	f1ID := uuid.New()
	f2ID := uuid.New()
	lateSecret := "LATE_REGISTERED_SECRET_XYZ"

	if saved, sErr := repo.SaveFinding(ctx, verify.FindingRecord{
		ID:                f1ID,
		ProjectID:         projectID,
		RunID:             runID,
		CandidateID:       "c-1",
		Class:             model.VulnClass("bola"),
		EndpointID:        "GET /orders/1",
		SourceRef:         verify.SourceRef{File: "a.go", Line: 1},
		TentativeSeverity: model.SeverityHigh,
		Verdict:           checks.VerdictVulnerable,
		Reasoning:         "contains " + lateSecret,
		PlanHash:          "h1",
		StartedAt:         now,
		FinishedAt:        now,
		Exchanges: []verify.ExchangeRecord{{
			Seq:          1,
			AuthCtx:      "userA",
			Method:       http.MethodGet,
			URL:          "https://api.example.com/orders/1",
			HasResponse:  true,
			Status:       200,
			ResponseBody: []byte(`{"leak":"` + lateSecret + `"}`),
			StartedAt:    now,
			DurationMS:   10,
		}},
	}); sErr != nil || !saved {
		t.Fatalf("SaveFinding f1: saved=%t err=%v", saved, sErr)
	}

	if saved, sErr := repo.SaveFinding(ctx, verify.FindingRecord{
		ID:                f2ID,
		ProjectID:         projectID,
		RunID:             runID,
		CandidateID:       "c-2",
		Class:             model.VulnClass("sqli"),
		EndpointID:        "GET /search",
		SourceRef:         verify.SourceRef{File: "b.go", Line: 2},
		TentativeSeverity: model.SeverityMedium,
		Verdict:           checks.VerdictNotVulnerable,
		Reasoning:         "clean finding",
		PlanHash:          "h2",
		StartedAt:         now,
		FinishedAt:        now,
	}); sErr != nil || !saved {
		t.Fatalf("SaveFinding f2: saved=%t err=%v", saved, sErr)
	}

	// Register secret AFTER saving -> display must re-mask it!
	secrets.Set(projectID, lateSecret)

	det, err := repo.GetFindingDetail(ctx, projectID, f1ID)
	if err != nil {
		t.Fatalf("GetFindingDetail: %v", err)
	}
	if det.Reasoning == nil || strings.Contains(*det.Reasoning, lateSecret) || !strings.Contains(*det.Reasoning, "****") {
		t.Fatalf("expected late secret re-masked in reasoning, got %v", det.Reasoning)
	}
	if len(det.Exchanges) != 1 || det.Exchanges[0].Response == nil || strings.Contains(det.Exchanges[0].Response.Body, lateSecret) {
		t.Fatalf("expected late secret re-masked in exchange body, got %+v", det.Exchanges)
	}

	// Copy f1's ciphertext into f2's row -> AAD mismatch must cause detail_error="decryption_failed" on f2 while f1 still returns normally.
	if _, execErr := pool.Exec(ctx, `
		UPDATE findings
		SET detail_ciphertext = (SELECT detail_ciphertext FROM findings WHERE id = $1)
		WHERE id = $2`,
		f1ID, f2ID,
	); execErr != nil {
		t.Fatalf("tamper ciphertext: %v", execErr)
	}

	list, err := repo.ListFindings(ctx, projectID, nil)
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len(list) = %d, want 2", len(list))
	}
	if list[0].CandidateID != "c-1" || list[0].DetailError != "" || list[0].Reasoning == nil {
		t.Fatalf("finding 0 unexpected: %+v", list[0])
	}
	if list[1].CandidateID != "c-2" || list[1].DetailError != verify.DecryptionFailed || list[1].Reasoning != nil {
		t.Fatalf("finding 1 expected decryption_failed, got %+v", list[1])
	}

	// Check Progress and Summary.
	prog, err := repo.Progress(ctx, projectID)
	if err != nil {
		t.Fatalf("Progress: %v", err)
	}
	if prog.Total != 2 || prog.Completed != 2 {
		t.Fatalf("Progress = %+v, want {2 2}", prog)
	}
	sum, err := repo.Summary(ctx, projectID)
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if sum.Vulnerable != 1 || sum.NotVulnerable != 1 || sum.Inconclusive != 0 {
		t.Fatalf("Summary = %+v, want {1 1 0}", sum)
	}
}
