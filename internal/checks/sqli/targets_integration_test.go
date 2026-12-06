//go:build targets

// The integration tests need the validation targets published on 127.0.0.1:
//
//	docker compose -f testdata/targets/compose.yaml -f testdata/targets/compose.loopback.yaml up -d --build --wait
//	WK_REQUIRE_SEMGREP=1 go test -tags targets ./internal/checks/sqli -run "TestSQLiIntegration|TestSQLiNoDataChange"
//	docker compose -f testdata/targets/compose.yaml -f testdata/targets/compose.loopback.yaml down -v
package sqli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/mask"
	wkplan "github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify"
)

var (
	dbSuiteOnce sync.Once
	dbSuite     *dbtest.Suite
	dbSuiteErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if dbSuite != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = dbSuite.Close(ctx)
		cancel()
	}
	os.Exit(code)
}

func newTargetsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbSuiteOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		dbSuite, dbSuiteErr = dbtest.NewSuite(ctx)
	})
	if dbSuiteErr != nil {
		t.Fatalf("start dbtest suite: %v", dbSuiteErr)
	}
	pool, _ := dbSuite.NewDB(t)
	return pool
}

func newTargetsEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	kp, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(kp)
}

type auditEvent struct {
	raw     audit.StoredEvent
	summary map[string]any
	detail  map[string]any
}

type targetHarness struct {
	pool       *pgxpool.Pool
	projectID  uuid.UUID
	base       string
	baseURL    *url.URL
	authSvc    *authctx.Service
	auditStore *audit.Store
	recorder   *audit.Recorder
	harness    checks.Sender
}

func setupTargetHarness(t *testing.T, manifest *targetManifest, target targetEntry) *targetHarness {
	t.Helper()
	ctx := t.Context()
	base := "http://127.0.0.1:" + strconv.Itoa(target.LoopbackPort)
	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse base URL %q: %v", base, err)
	}

	pool := newTargetsPool(t)
	env := newTargetsEnvelope(t)
	projectSvc := project.NewService(pool)
	auditStore := audit.NewStore(env)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(auditStore, mask.New(authSvc))
	authSvc.SetAuditor(recorder)

	var created *project.Project
	err = db.WithTx(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		var txErr error
		created, txErr = projectSvc.CreateTx(ctx, tx, project.Metadata{
			Name:                  "sqli-" + target.ID,
			StartURL:              base + "/",
			AllowedAPIDomains:     []string{"127.0.0.1"},
			AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
			RateLimitRPS:          50,
			MaxConcurrency:        4,
			RequestTimeoutSeconds: 15,
		}, "op-1", nil)
		return txErr
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}

	for _, u := range manifest.Users {
		ids := make([]string, len(u.Orders))
		for i, id := range u.Orders {
			ids[i] = strconv.FormatInt(id, 10)
		}
		if _, regErr := authSvc.Register(ctx, created.ID, "op-1", authctx.RegisterInput{
			Name:           u.Name,
			Kind:           authctx.KindBearer,
			Secret:         authctx.NewSecretString(u.Token),
			KnownObjectIDs: map[string][]string{"order": ids},
		}); regErr != nil {
			t.Fatalf("register %s: %v", u.Name, regErr)
		}
	}

	gate := transport.NewGate(projectSvc.Repository(), recorder, pool)
	t.Cleanup(gate.CloseIdleConnections)
	gateSender, err := gate.ForProject(ctx, created.ID)
	if err != nil {
		t.Fatalf("ForProject: %v", err)
	}
	harness, err := authSvc.NewHarness(ctx, created.ID, gateSender)
	if err != nil {
		t.Fatalf("NewHarness: %v", err)
	}

	return &targetHarness{
		pool:       pool,
		projectID:  created.ID,
		base:       base,
		baseURL:    baseURL,
		authSvc:    authSvc,
		auditStore: auditStore,
		recorder:   recorder,
		harness:    harness,
	}
}

func sqliCandidateOf(t *testing.T, manifest *targetManifest, lang string) checks.Candidate {
	t.Helper()
	chk := mustNewCheck(t, config.DefaultSQLi())
	for _, target := range manifest.Targets {
		if target.Lang != lang || target.Variant != "vulnerable" {
			continue
		}
		res := analyzeTarget(t, target)
		cands, err := checks.RunPropose(t.Context(), chk, res.Model)
		if err != nil || len(cands) != 1 || cands[0].Endpoint.ID != "GET /products/search" || cands[0].Discriminator != "query:category" {
			t.Fatalf("RunPropose(%s) = %+v, %v; want single GET /products/search query:category candidate", target.ID, cands, err)
		}
		return cands[0]
	}
	t.Fatalf("no vulnerable variant for %s", lang)
	return checks.Candidate{}
}

func listAudit(t *testing.T, store *audit.Store, pool *pgxpool.Pool, pid uuid.UUID, typ audit.EventType) []auditEvent {
	t.Helper()
	events, err := store.List(t.Context(), pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{typ}, Limit: 1000})
	if err != nil {
		t.Fatalf("list %s: %v", typ, err)
	}
	out := make([]auditEvent, 0, len(events))
	for _, ev := range events {
		decoded := auditEvent{raw: ev}
		if err := json.Unmarshal(ev.Summary, &decoded.summary); err != nil {
			t.Fatalf("decode %s summary: %v", typ, err)
		}
		if len(ev.Detail) > 0 {
			if err := json.Unmarshal(ev.Detail, &decoded.detail); err != nil {
				t.Fatalf("decode %s detail: %v", typ, err)
			}
		}
		out = append(out, decoded)
	}
	return out
}

func TestSQLiIntegration(t *testing.T) {
	manifest := loadManifest(t)
	chk := mustNewCheck(t, config.DefaultSQLi())

	for _, target := range manifest.Targets {
		if !target.Runnable {
			continue
		}
		t.Run(target.ID, func(t *testing.T) {
			ctx := t.Context()
			th := setupTargetHarness(t, manifest, target)

			res := analyzeTarget(t, target)
			cand := sqliCandidateOf(t, manifest, target.Lang)

			infos, err := th.authSvc.PlanningInfo(ctx, nil, th.projectID)
			if err != nil {
				t.Fatalf("PlanningInfo: %v", err)
			}
			targetEnv := wkplan.BuildEnvFromPlanningInfo(th.baseURL, res.Model, infos)

			plan, err := checks.RunPlan(ctx, chk, cand, targetEnv)
			if err != nil {
				t.Fatalf("RunPlan: %v", err)
			}

			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			abort := verify.NewAuditAbort(cancel)

			// Production send chain: exchangeRecorder -> planGuard -> Observer -> auth harness -> Scope Gate.
			result, _, err := verify.RunCandidateWithChain(
				runCtx,
				chk,
				cand,
				targetEnv,
				plan,
				th.harness,
				th.recorder,
				th.pool,
				th.projectID,
				abort,
			)
			if err != nil {
				t.Fatalf("RunCandidateWithChain: %v", err)
			}
			if len(result.Violations) > 0 {
				t.Fatalf("plan violations: %v", result.Violations)
			}

			t.Logf("verdict=%s exchanges=%d reasoning:\n%s", result.Verdict, len(result.Evidence.Exchanges), result.Evidence.Reasoning)

			switch target.Variant {
			case "vulnerable":
				if result.Verdict != checks.VerdictVulnerable {
					t.Errorf("verdict = %s, want vulnerable\n%s", result.Verdict, result.Evidence.Reasoning)
				}
				received := 0
				for _, ex := range result.Evidence.Exchanges {
					if ex.Err == nil && ex.Error == "" {
						received++
					}
				}
				if received == 0 {
					t.Errorf("vulnerable evidence has 0 received exchanges")
				}
			case "fixed":
				if result.Verdict != checks.VerdictNotVulnerable {
					t.Errorf("verdict = %s, want not_vulnerable\n%s", result.Verdict, result.Evidence.Reasoning)
				}
			}

			// Verify all outbound traffic passed through Scope Gate to the target only.
			exchanges := listAudit(t, th.auditStore, th.pool, th.projectID, audit.TypeHTTPExchange)
			decisions := listAudit(t, th.auditStore, th.pool, th.projectID, audit.TypeScopeDecision)
			if len(exchanges) != len(result.Evidence.Exchanges) || len(decisions) != len(exchanges) {
				t.Errorf("audit http_exchange=%d scope_decision=%d, want %d each",
					len(exchanges), len(decisions), len(result.Evidence.Exchanges))
			}
			for _, ev := range exchanges {
				request, _ := ev.detail["request"].(map[string]any)
				rawURL, _ := request["url"].(string)
				if ev.summary["method"] != "GET" || ev.summary["host"] != "127.0.0.1" || !strings.HasPrefix(rawURL, th.base+"/") {
					t.Errorf("http_exchange %v to %q, want GET to %s", ev.summary, rawURL, th.base)
				}
			}
			for _, ev := range decisions {
				if ev.summary["decision"] != "allowed" {
					t.Errorf("scope_decision = %v, want allowed", ev.summary)
				}
			}
		})
	}
}

func fetchUserOrders(t *testing.T, ctx context.Context, th *targetHarness, users []targetUser) map[string][]byte {
	t.Helper()
	snapshot := make(map[string][]byte)
	for _, u := range users {
		for _, orderID := range u.Orders {
			key := fmt.Sprintf("%s/%d", u.Name, orderID)
			pr := checks.PlannedRequest{
				AuthCtx: u.Name,
				Method:  "GET",
				URL:     fmt.Sprintf("%s/orders/%d", th.base, orderID),
				Note:    "snapshot order " + key,
			}
			req, err := checks.NewRequest(ctx, pr)
			if err != nil {
				t.Fatalf("NewRequest(%s): %v", key, err)
			}
			resp, err := th.harness.Do(ctx, req)
			if err != nil {
				t.Fatalf("fetch order %s: %v", key, err)
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				t.Fatalf("read order %s: %v", key, readErr)
			}
			if resp.StatusCode != 200 {
				t.Fatalf("order %s status = %d, want 200 (body=%q)", key, resp.StatusCode, string(body))
			}
			snapshot[key] = body
		}
	}
	return snapshot
}

func TestSQLiNoDataChange(t *testing.T) {
	manifest := loadManifest(t)
	chk := mustNewCheck(t, config.DefaultSQLi())

	for _, target := range manifest.Targets {
		if !target.Runnable || target.Variant != "vulnerable" {
			continue
		}
		t.Run(target.ID, func(t *testing.T) {
			ctx := t.Context()
			th := setupTargetHarness(t, manifest, target)

			before := fetchUserOrders(t, ctx, th, manifest.Users)

			res := analyzeTarget(t, target)
			cand := sqliCandidateOf(t, manifest, target.Lang)
			infos, err := th.authSvc.PlanningInfo(ctx, nil, th.projectID)
			if err != nil {
				t.Fatalf("PlanningInfo: %v", err)
			}
			targetEnv := wkplan.BuildEnvFromPlanningInfo(th.baseURL, res.Model, infos)
			plan, err := checks.RunPlan(ctx, chk, cand, targetEnv)
			if err != nil {
				t.Fatalf("RunPlan: %v", err)
			}

			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			abort := verify.NewAuditAbort(cancel)

			result, _, err := verify.RunCandidateWithChain(
				runCtx,
				chk,
				cand,
				targetEnv,
				plan,
				th.harness,
				th.recorder,
				th.pool,
				th.projectID,
				abort,
			)
			if err != nil {
				t.Fatalf("RunCandidateWithChain: %v", err)
			}
			if result.Verdict != checks.VerdictVulnerable {
				t.Fatalf("verdict = %s, want vulnerable", result.Verdict)
			}

			after := fetchUserOrders(t, ctx, th, manifest.Users)
			for key, wantBody := range before {
				gotBody, ok := after[key]
				if !ok {
					t.Errorf("order %s missing after verification", key)
					continue
				}
				if !bytes.Equal(gotBody, wantBody) {
					t.Errorf("order %s changed after verification:\nbefore: %s\nafter:  %s", key, wantBody, gotBody)
				}
			}
		})
	}
}
