package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/builtin"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/intake"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/normalize/llmadapter"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/report"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify"
	"github.com/sudabon/whiteknight/internal/webui"
)

const httpReadHeaderTimeout = 10 * time.Second

// app holds all initialized runtime components for the serve subcommand.
type app struct {
	cfg          config.Config
	logger       *slog.Logger
	pool         *pgxpool.Pool
	blobs        *blob.LocalFS
	envelope     *crypto.Envelope
	projects     *project.Service
	authContexts *authctx.Service
	recorder     *audit.Recorder
	gate         *transport.Gate
	// llmGateway is the only path to the LLM (normalization, oracle assistance,
	// and report writing receive it as llm.Gateway).
	llmGateway    llm.Gateway
	registry      *checks.Registry
	staticRepo    *static.Repository
	candidateRepo *investigation.CandidateRepository
	planRepo      *plan.Repository
	approvalRepo  *approval.Repository
	planningStep  *plan.PlanningStep
	replanner     *plan.Replanner
	approvalSvc   *approval.Service
	pipeline      *investigation.Pipeline
	verifyRepo    *verify.Repository
	verifyJob     *verify.Job
	reportStore   *report.Store
	reportSvc     *report.Service
	auditStore    *audit.Store
	usageRepo     *llm.UsageRepo
	runner        *jobs.Runner
	echo          *echo.Echo
	webRoot       *os.Root
	httpSrv       *http.Server
	listener      net.Listener
}

type bootOptions struct {
	registerJobs func(r *jobs.Runner)
	checks       []checks.Check           // nil uses the built-in list.
	postSteps    []investigation.PostStep // optional post-investigation steps.
}

// bootApp initializes all engine components in the required startup order:
// Check registry -> static rule validation -> config -> logger -> DB -> migrations -> recovery -> job runner -> HTTP listener.
func bootApp(ctx context.Context, lookupEnv func(string) (string, bool), logOut io.Writer, opts bootOptions) (_ *app, bootErr error) {
	checkList := opts.checks
	if checkList == nil {
		sqliCfg, sqliErr := config.LoadSQLiFrom(lookupEnv)
		if sqliErr != nil {
			return nil, fmt.Errorf("load sqli config: %w", sqliErr)
		}
		var allErr error
		checkList, allErr = builtin.All(sqliCfg)
		if allErr != nil {
			return nil, fmt.Errorf("init builtin checks: %w", allErr)
		}
	}
	registry, err := checks.NewRegistry(checkList...)
	if err != nil {
		return nil, fmt.Errorf("register checks: %w", err)
	}
	regChecks := make([]checks.Check, 0, len(registry.List()))
	for _, r := range registry.List() {
		regChecks = append(regChecks, r.Check)
	}
	compiledRules, err := static.CompileBuiltinAndProviders(static.CollectProviderRules(regChecks))
	if err != nil {
		return nil, fmt.Errorf("validate static rules: %w", err)
	}

	// 1. Config, operators, KEKs, and BlobStore validation (fail closed before opening ports).
	cfg, err := config.LoadFrom(lookupEnv)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	webRoot, err := cfg.OpenWebDir()
	if err != nil {
		return nil, err
	}
	if webRoot != nil {
		defer func() {
			if bootErr != nil {
				_ = webRoot.Close()
			}
		}()
	}
	// LLM settings and the pricing table are read even when the LLM is
	// disabled, so existing usage records can still be priced.
	llmCfg, err := llm.LoadConfig(lookupEnv)
	if err != nil {
		return nil, fmt.Errorf("load llm config: %w", err)
	}
	pricing, err := llm.LoadPricing(llmCfg.PricingFile)
	if err != nil {
		return nil, fmt.Errorf("load llm pricing: %w", err)
	}

	operators, err := config.LoadOperators(cfg.OperatorsFile)
	if err != nil {
		return nil, fmt.Errorf("load operators: %w", err)
	}
	authenticator, err := auth.NewAuthenticator(operators)
	if err != nil {
		return nil, fmt.Errorf("init auth: %w", err)
	}

	keyProvider, err := crypto.NewStaticKeyProvider(cfg.KEKs, cfg.ActiveKEKID)
	if err != nil {
		return nil, fmt.Errorf("init crypto keys: %w", err)
	}
	envelope := crypto.NewEnvelope(keyProvider)

	blobStore, err := blob.NewLocalFS(cfg.BlobDir)
	if err != nil {
		return nil, fmt.Errorf("init blob store: %w", err)
	}

	// 2. Logger
	logger := server.NewLogger(logOut, cfg.LogLevel)
	logger.Info("starting whiteknight engine", "config", cfg.String())
	logger.Info("llm gateway configuration", "llm", llmCfg, "pricing_entries", len(pricing.Entries))
	report.CheckRemediationTemplates(registry, logger)
	if llmCfg.PlaintextAPIKey() {
		logger.Warn("llm api key is sent in plaintext because " + llm.EnvBaseURL + " uses http; use https unless the endpoint is on a trusted internal network")
	}

	// 3. DB
	pool, err := db.OpenPool(ctx, cfg.DatabaseURL)
	if err != nil {
		_ = blobStore.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}

	// 4. Migrations
	if err = db.Migrate(ctx, pool); err != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	// 5. Services & startup recovery (before job runner and HTTP server)
	sourceIntake, err := intake.New(cfg.Intake, blobStore, logger)
	if err != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("initialize source intake: %w", err)
	}
	if err = sourceIntake.Reconcile(ctx, pool); err != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("reconcile source intake: %w", err)
	}
	// Audit trail and authentication contexts: every state transition (including
	// startup recovery below) is recorded in the transition's own transaction, and
	// registered (including soft-deleted) auth context secrets feed the masker.
	auditStore := audit.NewStore(envelope)
	projectSvc := project.NewService(pool)
	authctxSvc := authctx.NewService(pool, envelope, projectSvc, nil, authctx.WithLogger(logger))
	masker := mask.New(authctxSvc)
	recorder := audit.NewRecorder(auditStore, masker,
		audit.WithMaxBodyBytes(cfg.Sender.MaxBodyBytes),
		audit.WithLogger(logger),
	)
	authctxSvc.SetAuditor(recorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))
	// The Scope Gate is the only sender to diagnosis targets (used by #11 onwards).
	gate := transport.NewGate(projectSvc.Repository(), recorder, pool,
		transport.WithOptions(transport.OptionsFromConfig(cfg.Sender)),
		transport.WithLogger(logger),
	)
	usageRepo := llm.NewUsageRepo(pool)
	llmGateway, err := llm.New(llmCfg, llm.Deps{
		Projects: projectSvc.Repository(),
		Masker:   llm.NewAuditMasker(masker),
		Usage:    usageRepo,
		Logger:   logger,
	})
	if err != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("initialize llm gateway: %w", err)
	}
	runner := jobs.NewRunner(
		pool,
		projectSvc,
		jobs.WithConcurrency(cfg.WorkerConcurrency),
		jobs.WithLogger(logger),
	)
	projectSvc.SetJobCanceller(runner)

	semgrepRunner := semgrep.NewRunner(cfg.Static, semgrep.NewAuditAdapter(recorder, pool))
	staticAnalyzer := static.NewAnalyzer(cfg.Static, semgrepRunner, compiledRules)
	staticRepo := static.NewRepository(pool)
	candidateRepo := investigation.NewCandidateRepository(pool)
	normalizer := &normalize.Normalizer{
		Limits: cfg.Normalize,
		LLM:    llmadapter.New(llmGateway, llmCfg),
	}
	planRepo := plan.NewRepository(pool)
	approvalRepo := approval.NewRepository(pool)
	scopeChecker := plan.ScopeCheckerFunc(func(pCtx context.Context, projectID uuid.UUID, rawURL string) (bool, string, error) {
		d, pErr := gate.Precheck(pCtx, projectID, rawURL)
		if pErr != nil {
			return false, "", pErr
		}
		return d.Allowed, d.Reason, nil
	})
	planner := plan.NewPlanner(
		registry,
		scopeChecker,
		plan.WithPlanTimeout(cfg.Plan.PlanTimeout),
		plan.WithPlannerLogger(logger),
	)
	planningStep := plan.NewPlanningStep(projectSvc, authctxSvc, planner, planRepo)
	replanner := plan.NewReplanner(
		authctxSvc,
		planner,
		planRepo,
		approvalRepo,
		recorder,
		plan.WithReplanTimeout(cfg.Plan.ReplanTimeout),
	)
	authctxSvc.RegisterChangeHook(replanner)

	pipeline := investigation.NewPipeline(investigation.Deps{
		Projects:       projectSvc,
		Sources:        sourceIntake.Sources(pool),
		Normalizer:     normalizer,
		Analyzer:       staticAnalyzer,
		StaticRepo:     staticRepo,
		CandidateRepo:  candidateRepo,
		Registry:       registry,
		ProposeTimeout: cfg.Static.ProposeTimeout,
		Logger:         logger,
	})
	if regErr := pipeline.RegisterPostStep(planningStep); regErr != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("register verification planning post step: %w", regErr)
	}
	for _, step := range opts.postSteps {
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			pool.Close()
			_ = blobStore.Close()
			return nil, fmt.Errorf("register investigation post step: %w", regErr)
		}
	}
	runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)

	verifyRepo := verify.NewRepository(pool, envelope, masker)
	verifyJob := verify.NewJob(verify.JobDeps{
		Pool:             pool,
		Projects:         projectSvc,
		StaticRepo:       staticRepo,
		AuthContexts:     authctxSvc,
		Gate:             gate,
		Recorder:         recorder,
		Registry:         registry,
		Repo:             verifyRepo,
		LLM:              llmGateway,
		Masker:           masker,
		CandidateTimeout: cfg.Verify.CandidateTimeout,
		Logger:           logger,
	})
	runner.Register(verify.JobKindVerify, verifyJob.HandleJob)

	if opts.registerJobs != nil {
		opts.registerJobs(runner)
	}

	if err = runner.Recover(ctx); err != nil {
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("recover jobs: %w", err)
	}

	// 6. Start job runner
	runner.Start(ctx)

	// 7. Assemble HTTP server and bind listener
	projectHandler := project.NewHandler(projectSvc, sourceIntake)
	authctxHandler := authctx.NewHandler(authctxSvc)
	investigateHandler := investigation.NewHandler(pool, projectSvc, runner)
	candidateView := approval.NewViewBuilder(pool, planRepo, approvalRepo, authctxSvc, masker, registry)
	approvalSvc := approval.NewService(pool, projectSvc, planRepo, approvalRepo, recorder, registry)
	approvalHandler := approval.NewHandler(candidateView, approvalSvc)
	verifyHandler := verify.NewHandler(pool, projectSvc, runner, verifyRepo)
	reportStore := report.NewStore(pool, blobStore, envelope)
	reportCollector := report.NewCollector(report.CollectorDeps{
		Findings: &reportFindingsAdapter{repo: verifyRepo},
		Statuses: &reportStatusAdapter{
			pool:          pool,
			planRepo:      planRepo,
			approvalRepo:  approvalRepo,
			candidateRepo: candidateRepo,
		},
		Investigation: &reportInvestigationAdapter{
			staticRepo:    staticRepo,
			candidateRepo: candidateRepo,
		},
		AuthContexts: &reportAuthInfoAdapter{svc: authctxSvc},
		Secrets:      authctxSvc,
		MaxBodyBytes: cfg.Report.MaxBodyBytes,
	})
	reportSvc := report.NewService(report.ServiceDeps{
		Pool:      pool,
		Projects:  projectSvc,
		Collector: reportCollector,
		Store:     reportStore,
		LLM:       llmGateway,
		Config:    cfg.Report,
		Logger:    logger,
	})
	reportHandler := report.NewHandler(reportSvc)
	auditHandler := audit.NewHandler(auditStore, pool, masker)
	llmUsageHandler := llm.NewUsageHandler(usageRepo, llmCfg, pricing)
	e := server.New(server.Deps{
		Logger: logger,
		Auth:   authenticator,
		DB:     pool,
		RegisterRoutes: []func(*echo.Group){
			projectHandler.RegisterRoutes,
			authctxHandler.RegisterRoutes,
			investigateHandler.RegisterRoutes,
			approvalHandler.RegisterRoutes,
			verifyHandler.RegisterRoutes,
			reportHandler.RegisterRoutes,
			auditHandler.RegisterRoutes,
			llmUsageHandler.RegisterRoutes,
		},
	})
	if webRoot != nil {
		webui.Register(e, webRoot)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", cfg.HTTPAddr)
	if err != nil {
		_ = runner.Shutdown(cfg.ShutdownTimeout)
		pool.Close()
		_ = blobStore.Close()
		return nil, fmt.Errorf("listen %s: %w", cfg.HTTPAddr, err)
	}

	readTimeout := max(httpReadHeaderTimeout, cfg.Intake.Timeout)
	writeTimeout := readTimeout
	// Allow separate budgets for reading, preparing, and committing an upload.
	for range 2 {
		writeTimeout += min(cfg.Intake.Timeout, time.Duration(math.MaxInt64)-writeTimeout)
	}
	if reportWriteTimeout := cfg.Report.LLMBudget + 30*time.Second; reportWriteTimeout > writeTimeout {
		writeTimeout = reportWriteTimeout
	}
	httpSrv := &http.Server{
		Handler:           e,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
	}

	return &app{
		cfg:           cfg,
		logger:        logger,
		pool:          pool,
		blobs:         blobStore,
		envelope:      envelope,
		projects:      projectSvc,
		authContexts:  authctxSvc,
		recorder:      recorder,
		gate:          gate,
		llmGateway:    llmGateway,
		registry:      registry,
		staticRepo:    staticRepo,
		candidateRepo: candidateRepo,
		planRepo:      planRepo,
		approvalRepo:  approvalRepo,
		planningStep:  planningStep,
		replanner:     replanner,
		approvalSvc:   approvalSvc,
		pipeline:      pipeline,
		verifyRepo:    verifyRepo,
		verifyJob:     verifyJob,
		reportStore:   reportStore,
		reportSvc:     reportSvc,
		auditStore:    auditStore,
		usageRepo:     usageRepo,
		runner:        runner,
		echo:          e,
		webRoot:       webRoot,
		httpSrv:       httpSrv,
		listener:      ln,
	}, nil
}

// Addr returns the bound TCP address (useful when listening on :0 in tests).
func (a *app) Addr() string {
	return a.listener.Addr().String()
}

// Serve serves HTTP until ctx is cancelled, then performs graceful shutdown.
func (a *app) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		a.logger.Info("http server listening", "addr", a.Addr())
		if err := a.httpSrv.Serve(a.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		a.shutdownResources()
		return err
	case <-ctx.Done():
		a.logger.Info("shutting down whiteknight engine")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
		defer cancel()

		httpErr := a.httpSrv.Shutdown(shutdownCtx)
		runnerErr := a.runner.Shutdown(a.cfg.ShutdownTimeout)
		a.gate.CloseIdleConnections()
		if c, ok := a.llmGateway.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
		a.closeStorage()

		serveErr := <-errCh
		return errors.Join(httpErr, runnerErr, serveErr)
	}
}

func (a *app) shutdownResources() {
	_ = a.runner.Shutdown(a.cfg.ShutdownTimeout)
	a.closeStorage()
}

func (a *app) closeStorage() {
	a.pool.Close()
	_ = a.blobs.Close()
	if a.webRoot != nil {
		_ = a.webRoot.Close()
	}
}

func runServe(ctx context.Context, lookupEnv func(string) (string, bool), stdout, stderr io.Writer) int {
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	application, err := bootApp(sigCtx, lookupEnv, stdout, bootOptions{})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "startup failed: %v\n", err)
		return 1
	}

	if err := application.Serve(sigCtx); err != nil {
		_, _ = fmt.Fprintf(stderr, "server error: %v\n", err)
		return 1
	}
	return 0
}
