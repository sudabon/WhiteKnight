//go:build targets

// The integration test needs the validation targets published on 127.0.0.1:
//
//	docker compose -f testdata/targets/compose.yaml -f testdata/targets/compose.loopback.yaml up -d --build --wait
//	WK_REQUIRE_SEMGREP=1 go test -tags targets ./internal/checks/bola -run TestBOLAAgainstTargets
//	docker compose -f testdata/targets/compose.yaml -f testdata/targets/compose.loopback.yaml down -v
package bola_test

import (
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/mask"
	wkplan "github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/transport"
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
		key[i] = byte(i + 7)
	}
	kp, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(kp)
}

// auditEvent is a decoded audit event.
type auditEvent struct {
	raw     audit.StoredEvent
	summary map[string]any
	detail  map[string]any
}

func TestBOLAAgainstTargets(t *testing.T) {
	manifest := loadManifest(t)
	for _, target := range manifest.Targets {
		if !target.Runnable {
			continue
		}
		t.Run(target.ID, func(t *testing.T) {
			ctx := t.Context()
			base := "http://127.0.0.1:" + strconv.Itoa(target.LoopbackPort)

			// 1. A project whose scope admits the loopback target.
			pool := newTargetsPool(t)
			env := newTargetsEnvelope(t)
			projectSvc := project.NewService(pool)
			auditStore := audit.NewStore(env)
			authSvc := authctx.NewService(pool, env, projectSvc, nil)
			recorder := audit.NewRecorder(auditStore, mask.New(authSvc))
			authSvc.SetAuditor(recorder)
			var created *project.Project
			err := db.WithTx(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
				var txErr error
				created, txErr = projectSvc.CreateTx(ctx, tx, project.Metadata{
					Name: "bola-" + target.ID, StartURL: base + "/",
					AllowedAPIDomains: []string{"127.0.0.1"}, AllowedInternalCIDRs: []string{"127.0.0.1/32"},
					RateLimitRPS: 50, MaxConcurrency: 4, RequestTimeoutSeconds: 10,
				}, "op-1", nil)
				return txErr
			})
			if err != nil {
				t.Fatalf("create project: %v", err)
			}
			pid := created.ID

			// 2. The manifest users as bearer contexts with their order IDs as hints.
			for _, u := range manifest.Users {
				ids := make([]string, len(u.Orders))
				for i, id := range u.Orders {
					ids[i] = strconv.FormatInt(id, 10)
				}
				if _, regErr := authSvc.Register(ctx, pid, "op-1", authctx.RegisterInput{
					Name: u.Name, Kind: authctx.KindBearer, Secret: authctx.NewSecretString(u.Token),
					KnownObjectIDs: map[string][]string{"order": ids},
				}); regErr != nil {
					t.Fatalf("register %s: %v", u.Name, regErr)
				}
			}

			// 3. The candidate, obtained as in TestProposeOnTargets. A fixed variant
			// has no static candidate, so it is verified with the candidate of the
			// vulnerable variant of the same language: the same finding checked
			// against the fixed deployment.
			res := analyzeTarget(t, target)
			cand := ordersCandidateOf(t, manifest, target.Lang)

			// 4. The plan against the loopback base URL.
			infos, err := authSvc.PlanningInfo(ctx, nil, pid)
			if err != nil {
				t.Fatalf("PlanningInfo: %v", err)
			}
			baseURL, err := url.Parse(base)
			if err != nil {
				t.Fatal(err)
			}
			targetEnv := wkplan.BuildEnvFromPlanningInfo(baseURL, res.Model, infos)
			p, err := checks.RunPlan(ctx, bola.New(), cand, targetEnv)
			if err != nil {
				t.Fatalf("RunPlan: %v", err)
			}

			// 5. Verify through the authentication harness and the Scope Gate.
			gate := transport.NewGate(projectSvc.Repository(), recorder, pool)
			t.Cleanup(gate.CloseIdleConnections)
			gateSender, err := gate.ForProject(ctx, pid)
			if err != nil {
				t.Fatalf("ForProject: %v", err)
			}
			harness, err := authSvc.NewHarness(ctx, pid, gateSender)
			if err != nil {
				t.Fatalf("NewHarness: %v", err)
			}
			result, err := checks.RunVerify(ctx, bola.New(), cand, targetEnv, p, harness)
			if err != nil {
				t.Fatalf("RunVerify: %v", err)
			}
			if len(result.Violations) > 0 {
				t.Fatalf("plan violations: %v", result.Violations)
			}
			reasoning := result.Evidence.Reasoning
			t.Logf("verdict %s, %d exchanges, reasoning:\n%s", result.Verdict, len(result.Evidence.Exchanges), reasoning)

			users := []string{"admin", "userA", "userB"}
			switch target.Variant {
			case "vulnerable":
				if result.Verdict != checks.VerdictVulnerable {
					t.Errorf("verdict = %s, want vulnerable\n%s", result.Verdict, reasoning)
				}
				if len(result.Evidence.Exchanges) != 12 {
					t.Errorf("exchanges = %d, want 12", len(result.Evidence.Exchanges))
				}
				pairs := 0
				for _, victim := range users {
					for _, principal := range users {
						if principal == victim {
							continue
						}
						pair := fmt.Sprintf("%s→%s（order ", principal, victim)
						if strings.Contains(reasoning, pair) {
							pairs++
						} else {
							t.Errorf("reasoning does not record the exposed pair %s:\n%s", pair, reasoning)
						}
					}
				}
				if pairs != 6 {
					t.Errorf("exposed pairs = %d, want 6", pairs)
				}
			case "fixed":
				if result.Verdict != checks.VerdictNotVulnerable {
					t.Errorf("verdict = %s, want not_vulnerable\n%s", result.Verdict, reasoning)
				}
				adminCross := 0
				for _, ex := range result.Evidence.Exchanges {
					if ex.AuthCtx == "admin" && !strings.HasSuffix(ex.URL, "/orders/3001") {
						adminCross++
						if ex.StatusCode != 404 {
							t.Errorf("admin request %s = %d, want 404", ex.URL, ex.StatusCode)
						}
					}
				}
				if adminCross != 2 || !strings.Contains(reasoning, "admin 404 拒否") {
					t.Errorf("admin cross-user requests = %d, want 2 denied with 404\n%s", adminCross, reasoning)
				}
			}

			// 6. Safety of what was sent, from the project's audit records.
			exchanges := listAudit(t, auditStore, pool, pid, audit.TypeHTTPExchange)
			decisions := listAudit(t, auditStore, pool, pid, audit.TypeScopeDecision)
			if len(exchanges) != len(result.Evidence.Exchanges) || len(decisions) != len(exchanges) {
				t.Errorf("audit http_exchange = %d, scope_decision = %d, want %d each",
					len(exchanges), len(decisions), len(result.Evidence.Exchanges))
			}
			for _, ev := range exchanges {
				request, _ := ev.detail["request"].(map[string]any)
				rawURL, _ := request["url"].(string)
				if ev.summary["method"] != "GET" || ev.summary["host"] != "127.0.0.1" || !strings.HasPrefix(rawURL, base+"/") {
					t.Errorf("http_exchange %v to %q, want GET to %s", ev.summary, rawURL, base)
				}
				if headers, ok := request["headers"].(map[string]any); ok {
					if auth, present := headers["Authorization"]; present && fmt.Sprint(auth) != "[****]" {
						t.Errorf("http_exchange Authorization = %v, want masked", auth)
					}
				}
				for _, u := range manifest.Users {
					if strings.Contains(string(ev.raw.Summary), u.Token) || strings.Contains(string(ev.raw.Detail), u.Token) {
						t.Errorf("http_exchange records the plaintext credential of %s", u.Name)
					}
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

// ordersCandidateOf returns the single bola candidate proposed for the
// vulnerable variant of lang.
func ordersCandidateOf(t *testing.T, manifest *targetManifest, lang string) checks.Candidate {
	t.Helper()
	for _, target := range manifest.Targets {
		if target.Lang != lang || target.Variant != "vulnerable" {
			continue
		}
		cands, err := checks.RunPropose(t.Context(), bola.New(), analyzeTarget(t, target).Model)
		if err != nil || len(cands) != 1 || cands[0].Endpoint.ID != "GET /orders/{id}" {
			t.Fatalf("RunPropose(%s) = %+v, %v; want one GET /orders/{id} candidate", target.ID, cands, err)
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
