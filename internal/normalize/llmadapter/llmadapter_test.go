package llmadapter_test

import (
	"context"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/normalize/llmadapter"
	"github.com/sudabon/whiteknight/internal/project"
)

var (
	suiteOnce sync.Once
	suite     *dbtest.Suite
	suiteErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if suite != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = suite.Close(ctx)
		cancel()
	}
	os.Exit(code)
}

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	suiteOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		suite, suiteErr = dbtest.NewSuite(ctx)
	})
	if suiteErr != nil {
		t.Fatalf("start dbtest suite: %v", suiteErr)
	}
	pool, _ := suite.NewDB(t)
	return pool
}

func seedProject(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	var created *project.Project
	err := db.WithTx(context.Background(), pool, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = project.NewService(pool).CreateTx(ctx, tx, project.Metadata{
			Name:                  "normalize-llm",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		return err
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return created.ID
}

func enabledConfig(t *testing.T, baseURL string) llm.Config {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := llm.DefaultConfig()
	cfg.Enabled = true
	cfg.BaseURL = u
	cfg.Model = "local-model"
	cfg.Timeout = 5 * time.Second
	return cfg
}

const doc = `openapi: 3.0.3
info: {title: t, version: '1'}
paths:
  /admin/users:
    get:
      summary: List users
      responses: {'200': {description: ok}}
  /orders:
    get:
      security: [{bearerAuth: []}]
      responses: {'200': {description: ok}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`

func TestAdapter_NormalizeMeteredThroughGateway(t *testing.T) {
	pool := newPool(t)
	projectID := seedProject(t, pool)
	fake := llmtest.NewServer()
	defer fake.Close()
	fake.SetScenario(llmtest.Scenario{
		Content: `{"results":[{"endpoint_id":"GET /admin/users","requires_auth":"required","schemes":["bearerAuth"],"roles":["admin"],"rationale":"admin path"}]}`,
		Usage:   &llmtest.Usage{PromptTokens: 200, CompletionTokens: 40},
	})
	cfg := enabledConfig(t, fake.BaseURL())
	gw, err := llm.New(cfg, llm.Deps{
		Projects: project.NewRepository(pool),
		Masker:   llm.NewAuditMasker(mask.New(mask.NoSecrets{})),
		Usage:    llm.NewUsageRepo(pool),
	})
	if err != nil {
		t.Fatal(err)
	}

	n := &normalize.Normalizer{LLM: llmadapter.New(gw, cfg)}
	m, err := n.Normalize(context.Background(), projectID.String(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := m.EndpointByID("GET /admin/users")
	if ep.AuthInferred == nil || ep.AuthInferred.Status != model.AuthStatusRequired || ep.AuthInferred.Origin != model.AuthOriginLLM ||
		len(ep.AuthInferred.Roles) != 1 || ep.AuthInferred.Roles[0] != "admin" {
		t.Errorf("AuthInferred = %+v", ep.AuthInferred)
	}
	if ep.AuthRequired.Status != model.AuthStatusUnspecified {
		t.Errorf("AuthRequired = %+v", ep.AuthRequired)
	}
	if fake.RequestCount() != 1 {
		t.Errorf("the fake LLM received %d requests, want 1", fake.RequestCount())
	}

	rows, err := pool.Query(context.Background(), `SELECT project_id, stage, purpose, outcome, input_tokens, output_tokens FROM llm_usage_records`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var records int
	for rows.Next() {
		var (
			pid                     uuid.UUID
			stage, purpose, outcome string
			in, out                 int64
		)
		if err := rows.Scan(&pid, &stage, &purpose, &outcome, &in, &out); err != nil {
			t.Fatal(err)
		}
		records++
		if pid != projectID || stage != "investigating" || purpose != "normalize.auth_inference" || outcome != "success" || in != 200 || out != 40 {
			t.Errorf("usage record = %s %s %s %s %d/%d", pid, stage, purpose, outcome, in, out)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if records != 1 {
		t.Errorf("%d usage records, want 1", records)
	}
}

func TestAdapter_Disabled(t *testing.T) {
	cfg := llm.DefaultConfig()
	a := llmadapter.New(llm.Disabled(), cfg)
	if a.Available() {
		t.Error("an adapter for a disabled configuration is available")
	}
	m, err := (&normalize.Normalizer{LLM: a}).Normalize(context.Background(), uuid.NewString(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var unavailable int
	for _, w := range m.Warnings {
		if w.Code == normalize.WarnLLMUnavailable {
			unavailable++
		}
	}
	if unavailable != 1 {
		t.Errorf("warnings = %+v", m.Warnings)
	}
}

func TestAdapter_FailureKind(t *testing.T) {
	cfg := llm.DefaultConfig()
	cfg.Enabled = true
	a := llmadapter.New(llm.Disabled(), cfg)
	_, err := a.Complete(context.Background(), uuid.NewString(), normalize.LLMStage, normalize.LLMPurpose,
		[]normalize.LLMMessage{{Role: normalize.LLMRoleUser, Content: "x"}}, 10)
	if got := a.FailureKind(err); got != normalize.LLMFailureUnavailable {
		t.Errorf("FailureKind(disabled gateway) = %q, want unavailable", got)
	}
	_, err = a.Complete(context.Background(), "not-a-uuid", normalize.LLMStage, normalize.LLMPurpose, nil, 10)
	if got := a.FailureKind(err); got != string(llm.KindInvalidRequest) {
		t.Errorf("FailureKind(bad project ID) = %q, want invalid_request", got)
	}
	for _, kind := range []llm.Kind{llm.KindTimeout, llm.KindCanceled, llm.KindUpstreamError} {
		if got := a.FailureKind(&llm.Error{Kind: kind}); got != string(kind) {
			t.Errorf("FailureKind(%s) = %q", kind, got)
		}
	}
	if got := a.FailureKind(context.Canceled); got != "" {
		t.Errorf("FailureKind(unclassified) = %q, want empty", got)
	}
}
