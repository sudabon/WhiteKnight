package report

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

func newTestEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, 32)
	kp, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(kp)
}

func seedProjectInState(t *testing.T, pool *pgxpool.Pool, svc *project.Service, targetState project.State) *project.Project {
	t.Helper()
	ctx := t.Context()
	meta := project.Metadata{
		Name:                  "report-svc-test",
		StartURL:              "https://api.example.com",
		AllowedAPIDomains:     []string{"api.example.com"},
		RateLimitRPS:          1,
		MaxConcurrency:        1,
		RequestTimeoutSeconds: 10,
	}
	var proj *project.Project
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		proj, err = svc.CreateTx(txCtx, tx, meta, "alice", nil)
		return err
	}); err != nil {
		t.Fatalf("CreateTx: %v", err)
	}

	path := []project.State{
		project.StateInvestigating,
		project.StateAwaitingApproval,
		project.StateVerifying,
		project.StateReporting,
		project.StateDone,
	}
	if targetState == project.StateCreated {
		return proj
	}
	for _, st := range path {
		if _, err := svc.Transition(ctx, project.TransitionRequest{
			ProjectID: proj.ID,
			To:        st,
			Actor:     "alice",
		}); err != nil {
			t.Fatalf("Transition to %s: %v", st, err)
		}
		if st == targetState {
			break
		}
	}
	updated, err := svc.Get(ctx, proj.ID)
	if err != nil {
		t.Fatalf("Get project: %v", err)
	}
	return updated
}

func TestStoreEncryptedAtRest(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobDir := t.TempDir()
	blobs, err := blob.NewLocalFS(blobDir)
	if err != nil {
		t.Fatalf("NewLocalFS: %v", err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	env := newTestEnvelope(t)
	store := NewStore(pool, blobs, env)
	projSvc := project.NewService(pool)
	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	marker := "UNIQUE-PLAINTEXT-MARKER-77777"
	reportID := uuid.New()
	plaintext := []byte(`{"marker":"` + marker + `"}`)

	art, err := store.PutArtifact(t.Context(), proj.ID, reportID, FormatJSON, plaintext)
	if err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}

	if txErr := db.WithTx(t.Context(), pool, func(txCtx context.Context, tx pgx.Tx) error {
		return store.InsertGenerationTx(txCtx, tx, GenerationRecord{
			ProjectID:     proj.ID,
			Generation:    1,
			ReportID:      reportID,
			GeneratedAt:   time.Now().UTC(),
			GeneratedBy:   "alice",
			SchemaVersion: SchemaVersionV1,
			Counts:        Counts{Vulnerable: 1},
		}, []ArtifactRecord{art})
	}); txErr != nil {
		t.Fatalf("InsertGenerationTx: %v", txErr)
	}

	// Marker must not appear anywhere on disk in BlobStore.
	err = filepath.WalkDir(blobDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, rErr := os.ReadFile(p) //nolint:gosec // walks test blob directory in TempDir.
		if rErr != nil {
			return rErr
		}
		if bytes.Contains(raw, []byte(marker)) {
			t.Errorf("plaintext marker leaked in raw blob file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk blob dir: %v", err)
	}

	// Marker must not appear in any column of report_generations or report_artifacts.
	var genRow, artRow string
	if qErr := pool.QueryRow(t.Context(), `SELECT row_to_json(rg)::text FROM report_generations rg WHERE report_id = $1`, reportID).Scan(&genRow); qErr != nil {
		t.Fatalf("query generation row: %v", qErr)
	}
	if qErr := pool.QueryRow(t.Context(), `SELECT row_to_json(ra)::text FROM report_artifacts ra WHERE report_id = $1`, reportID).Scan(&artRow); qErr != nil {
		t.Fatalf("query artifact row: %v", qErr)
	}
	if strings.Contains(genRow, marker) || strings.Contains(artRow, marker) {
		t.Errorf("plaintext marker leaked in DB rows")
	}

	// Decrypted retrieval must return the marker intact.
	got, err := store.GetLatestArtifact(t.Context(), proj.ID, FormatJSON)
	if err != nil {
		t.Fatalf("GetLatestArtifact: %v", err)
	}
	if !bytes.Equal(got.Content, plaintext) {
		t.Errorf("retrieved content = %q, want %q", got.Content, plaintext)
	}
}

func TestStoreTamperDetected(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobDir := t.TempDir()
	blobs, err := blob.NewLocalFS(blobDir)
	if err != nil {
		t.Fatalf("NewLocalFS: %v", err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	env := newTestEnvelope(t)
	store := NewStore(pool, blobs, env)
	projSvc := project.NewService(pool)
	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	reportID := uuid.New()
	art, err := store.PutArtifact(t.Context(), proj.ID, reportID, FormatJSON, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}
	if txErr := db.WithTx(t.Context(), pool, func(txCtx context.Context, tx pgx.Tx) error {
		return store.InsertGenerationTx(txCtx, tx, GenerationRecord{
			ProjectID:     proj.ID,
			Generation:    1,
			ReportID:      reportID,
			GeneratedAt:   time.Now().UTC(),
			GeneratedBy:   "alice",
			SchemaVersion: SchemaVersionV1,
		}, []ArtifactRecord{art})
	}); txErr != nil {
		t.Fatalf("InsertGenerationTx: %v", txErr)
	}

	// Flip 1 byte in the stored ciphertext file.
	diskPath := filepath.Join(blobDir, filepath.FromSlash(art.BlobKey))
	raw, err := os.ReadFile(diskPath) //nolint:gosec // reads test blob file in TempDir.
	if err != nil {
		t.Fatalf("read raw blob: %v", err)
	}
	raw[len(raw)-1] ^= 0xFF
	if writeErr := os.WriteFile(diskPath, raw, 0o600); writeErr != nil { //nolint:gosec // tampers with test blob file in TempDir.
		t.Fatalf("tamper blob: %v", writeErr)
	}

	_, err = store.GetLatestArtifact(t.Context(), proj.ID, FormatJSON)
	if !errors.Is(err, ErrArtifactCorrupted) {
		t.Errorf("GetLatestArtifact after tamper err = %v, want ErrArtifactCorrupted", err)
	}
}

func TestStoreAADBinding(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobDir := t.TempDir()
	blobs, err := blob.NewLocalFS(blobDir)
	if err != nil {
		t.Fatalf("NewLocalFS: %v", err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	env := newTestEnvelope(t)
	store := NewStore(pool, blobs, env)
	projSvc := project.NewService(pool)
	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	reportID := uuid.New()
	jsonArt, err := store.PutArtifact(t.Context(), proj.ID, reportID, FormatJSON, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("PutArtifact json: %v", err)
	}
	mdArt, err := store.PutArtifact(t.Context(), proj.ID, reportID, FormatMarkdown, []byte("# report"))
	if err != nil {
		t.Fatalf("PutArtifact md: %v", err)
	}
	if txErr := db.WithTx(t.Context(), pool, func(txCtx context.Context, tx pgx.Tx) error {
		return store.InsertGenerationTx(txCtx, tx, GenerationRecord{
			ProjectID:     proj.ID,
			Generation:    1,
			ReportID:      reportID,
			GeneratedAt:   time.Now().UTC(),
			GeneratedBy:   "alice",
			SchemaVersion: SchemaVersionV1,
		}, []ArtifactRecord{jsonArt, mdArt})
	}); txErr != nil {
		t.Fatalf("InsertGenerationTx: %v", txErr)
	}

	// Copy the JSON ciphertext into the Markdown blob path; AAD binds format, so decryption MUST fail.
	jsonBytes, err := os.ReadFile(filepath.Join(blobDir, filepath.FromSlash(jsonArt.BlobKey))) //nolint:gosec // reads test blob file in TempDir.
	if err != nil {
		t.Fatalf("read json ciphertext: %v", err)
	}
	if writeErr := os.WriteFile(filepath.Join(blobDir, filepath.FromSlash(mdArt.BlobKey)), jsonBytes, 0o600); writeErr != nil { //nolint:gosec // swaps test blob files in TempDir.
		t.Fatalf("overwrite md ciphertext: %v", writeErr)
	}

	_, err = store.GetLatestArtifact(t.Context(), proj.ID, FormatMarkdown)
	if !errors.Is(err, ErrArtifactCorrupted) {
		t.Errorf("GetLatestArtifact after format swap err = %v, want ErrArtifactCorrupted", err)
	}
}

type failingPutBlobStore struct {
	blob.Store
	mu      sync.Mutex
	failPut bool
}

func (f *failingPutBlobStore) Put(ctx context.Context, key string, r io.Reader) (blob.Info, error) {
	f.mu.Lock()
	shouldFail := f.failPut
	f.mu.Unlock()
	if shouldFail {
		return blob.Info{}, errors.New("simulated blob store write failure")
	}
	return f.Store.Put(ctx, key, r)
}

func TestServiceGenerate(t *testing.T) {
	pool, _ := startDBSuite(t)
	env := newTestEnvelope(t)
	auditStore := audit.NewStore(env)
	masker := mask.New(mask.NoSecrets{})
	recorder := audit.NewRecorder(auditStore, masker)
	projSvc := project.NewService(pool, project.WithTransitionHooks(audit.NewTransitionHook(recorder)))

	newSvc := func(t *testing.T, bs blob.Store) *Service {
		t.Helper()
		collector := NewCollector(CollectorDeps{
			EngineVersion: "0.1.0",
			Findings: fakeFindingsSource{
				items: []FindingInput{
					{
						CandidateID:       "bola-1",
						Class:             "bola",
						EndpointID:        "GET /orders/{id}",
						Source:            &SourceLocation{File: "handler.go", Line: 42},
						Verdict:           VerdictVulnerable,
						Reasoning:         "userB read userA order",
						EvidenceAvailable: true,
						Exchanges: []ExchangeInput{
							{Seq: 1, AuthContext: "userB", Request: &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/orders/2"}, Response: &RawHTTPResponse{Status: 200, Body: []byte(`{"id":2}`)}},
						},
					},
				},
			},
			Secrets: mask.NoSecrets{},
		})
		return NewService(ServiceDeps{
			Pool:      pool,
			Projects:  projSvc,
			Collector: collector,
			Store:     NewStore(pool, bs, env),
			LLM:       llm.Disabled(),
			Config:    config.Report{MaxBodyBytes: 16 << 10, LLMBudget: 10 * time.Second, LLMMaxOutputTokens: 800},
		})
	}

	t.Run("reporting_transitions_to_done_and_regenerates_in_done", func(t *testing.T) {
		blobs, err := blob.NewLocalFS(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blobs.Close() })

		svc := newSvc(t, blobs)
		proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

		res1, err := svc.Generate(t.Context(), proj.ID, "alice", nil)
		if err != nil {
			t.Fatalf("Generate #1: %v", err)
		}
		if res1.Generation != 1 || res1.State != project.StateDone || res1.GeneratedBy != "alice" || len(res1.Formats) != 3 {
			t.Fatalf("res1 = %+v", res1)
		}

		// Verify project transitioned reporting->done with actor alice and 1 state_transition audit event.
		after1, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after1.State != project.StateDone {
			t.Fatalf("project state = %s, want done", after1.State)
		}
		lastTr := after1.Transitions[len(after1.Transitions)-1]
		if lastTr.From == nil || *lastTr.From != project.StateReporting || lastTr.To != project.StateDone || lastTr.Actor != "alice" {
			t.Errorf("last transition = %+v, want reporting->done by alice", lastTr)
		}
		var auditCount int
		if qErr := pool.QueryRow(t.Context(), `
			SELECT COUNT(*) FROM audit_events
			WHERE project_id = $1 AND type = 'state_transition'
			  AND summary->>'from' = 'reporting' AND summary->>'to' = 'done'`, proj.ID,
		).Scan(&auditCount); qErr != nil {
			t.Fatalf("query audit_events: %v", qErr)
		}
		if auditCount != 1 {
			t.Errorf("reporting->done state_transition audit count = %d, want 1", auditCount)
		}

		// Regenerate in done with json only -> generation 2, no new transition, gen 1 metadata preserved.
		transitionsBefore := len(after1.Transitions)
		gen1Before, err := svc.store.GetGenerationMetadata(t.Context(), proj.ID, 1)
		if err != nil {
			t.Fatal(err)
		}

		res2, err := svc.Generate(t.Context(), proj.ID, "bob", []Format{FormatJSON})
		if err != nil {
			t.Fatalf("Generate #2: %v", err)
		}
		if res2.Generation != 2 || res2.State != project.StateDone || len(res2.Formats) != 1 || res2.Formats[0] != FormatJSON {
			t.Fatalf("res2 = %+v", res2)
		}
		after2, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(after2.Transitions) != transitionsBefore {
			t.Errorf("transitions count grew from %d to %d on regeneration", transitionsBefore, len(after2.Transitions))
		}
		gen1After, err := svc.store.GetGenerationMetadata(t.Context(), proj.ID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !gen1After.GeneratedAt.Equal(gen1Before.GeneratedAt) || gen1After.GeneratedBy != gen1Before.GeneratedBy {
			t.Errorf("generation 1 metadata changed: before=%+v after=%+v", gen1Before, gen1After)
		}
	})

	t.Run("awaiting_approval_rejected_with_invalid_state", func(t *testing.T) {
		blobs, err := blob.NewLocalFS(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blobs.Close() })

		svc := newSvc(t, blobs)
		proj := seedProjectInState(t, pool, projSvc, project.StateAwaitingApproval)

		_, err = svc.Generate(t.Context(), proj.ID, "alice", nil)
		var invErr *ErrInvalidState
		if !errors.As(err, &invErr) || invErr.Current != project.StateAwaitingApproval {
			t.Fatalf("err = %v, want *ErrInvalidState(awaiting_approval)", err)
		}
	})

	t.Run("concurrent_generation_rejected_with_report_in_progress", func(t *testing.T) {
		blobs, err := blob.NewLocalFS(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blobs.Close() })

		svc := newSvc(t, blobs)
		proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

		started := make(chan struct{})
		release := make(chan struct{})
		svc.beforeCommit = func(context.Context) {
			close(started)
			<-release
		}

		var firstErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, firstErr = svc.Generate(t.Context(), proj.ID, "alice", nil)
		}()

		<-started
		_, secondErr := svc.Generate(t.Context(), proj.ID, "bob", nil)
		close(release)
		wg.Wait()

		if firstErr != nil {
			t.Fatalf("first generate failed: %v", firstErr)
		}
		if !errors.Is(secondErr, ErrReportInProgress) {
			t.Fatalf("second generate err = %v, want ErrReportInProgress", secondErr)
		}
	})

	t.Run("cancel_before_commit_rolls_back_blobs_and_returns_invalid_state", func(t *testing.T) {
		blobDir := t.TempDir()
		blobs, err := blob.NewLocalFS(blobDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blobs.Close() })

		svc := newSvc(t, blobs)
		proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

		svc.beforeCommit = func(ctx context.Context) {
			if _, cancelErr := projSvc.Cancel(ctx, proj.ID, "alice"); cancelErr != nil {
				t.Errorf("Cancel during generate: %v", cancelErr)
			}
		}

		_, err = svc.Generate(t.Context(), proj.ID, "alice", nil)
		var invErr *ErrInvalidState
		if !errors.As(err, &invErr) || invErr.Current != project.StateCancelled {
			t.Fatalf("err = %v, want *ErrInvalidState(cancelled)", err)
		}

		after, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.State != project.StateCancelled {
			t.Errorf("state = %s, want cancelled", after.State)
		}
		if _, err := svc.store.GetLatestArtifact(t.Context(), proj.ID, FormatJSON); !errors.Is(err, ErrReportNotFound) {
			t.Errorf("expected no persisted generation, got err=%v", err)
		}
		if count := countRegularFiles(t, blobDir); count != 0 {
			t.Errorf("expected 0 remaining blobs after rollback, found %d", count)
		}
	})

	t.Run("blob_put_failure_preserves_reporting_state_and_allows_retry", func(t *testing.T) {
		blobDir := t.TempDir()
		localFS, err := blob.NewLocalFS(blobDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = localFS.Close() })

		failStore := &failingPutBlobStore{Store: localFS, failPut: true}
		svc := newSvc(t, failStore)
		proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

		if _, genErr := svc.Generate(t.Context(), proj.ID, "alice", nil); genErr == nil {
			t.Fatal("expected error on blob Put failure, got nil")
		}

		afterFail, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if afterFail.State != project.StateReporting {
			t.Fatalf("state after Put failure = %s, want reporting", afterFail.State)
		}
		if _, getErr := svc.store.GetLatestArtifact(t.Context(), proj.ID, FormatJSON); !errors.Is(getErr, ErrReportNotFound) {
			t.Errorf("expected ErrReportNotFound after failure, got %v", getErr)
		}

		// Retry succeeds as generation 1.
		failStore.mu.Lock()
		failStore.failPut = false
		failStore.mu.Unlock()

		res, err := svc.Generate(t.Context(), proj.ID, "alice", nil)
		if err != nil {
			t.Fatalf("retry Generate: %v", err)
		}
		if res.Generation != 1 || res.State != project.StateDone {
			t.Fatalf("retry res = %+v, want gen=1 state=done", res)
		}
	})
}

func TestServiceDeterministic(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobs, err := blob.NewLocalFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	env := newTestEnvelope(t)
	projSvc := project.NewService(pool)
	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	t1 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	now := t1

	collector := NewCollector(CollectorDeps{
		EngineVersion: "0.1.0",
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "bola-1",
					Class:             "bola",
					EndpointID:        "GET /orders/{id}",
					Source:            &SourceLocation{File: "handler.go", Line: 42},
					Verdict:           VerdictVulnerable,
					Reasoning:         "userB read userA order",
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:         1,
							AuthContext: "userB",
							StartedAt:   project.Timestamp(t1.Add(-5 * time.Minute)),
							DurationMS:  12,
							Request:     &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/orders/2"},
							Response:    &RawHTTPResponse{Status: 200, Body: []byte(`{"id":2}`)},
						},
					},
				},
			},
		},
		Secrets: mask.NoSecrets{},
	})

	svc := NewService(ServiceDeps{
		Pool:      pool,
		Projects:  projSvc,
		Collector: collector,
		Store:     NewStore(pool, blobs, env),
		LLM:       llm.Disabled(),
		Config:    config.Report{MaxBodyBytes: 16 << 10, LLMBudget: 10 * time.Second, LLMMaxOutputTokens: 800},
		Clock:     func() time.Time { return now },
	})

	if _, err := svc.Generate(t.Context(), proj.ID, "alice", nil); err != nil {
		t.Fatalf("Generate #1: %v", err)
	}
	gen1 := map[Format][]byte{}
	for _, f := range AllFormats() {
		art, err := svc.GetLatest(t.Context(), proj.ID, f)
		if err != nil {
			t.Fatalf("GetLatest #1 %s: %v", f, err)
		}
		gen1[f] = art.Content
	}

	now = t2
	if _, err := svc.Generate(t.Context(), proj.ID, "bob", nil); err != nil {
		t.Fatalf("Generate #2: %v", err)
	}
	for _, f := range AllFormats() {
		art, err := svc.GetLatest(t.Context(), proj.ID, f)
		if err != nil {
			t.Fatalf("GetLatest #2 %s: %v", f, err)
		}
		norm1 := normalizeGenerationMetadata(f, gen1[f], 1, t1, "alice")
		norm2 := normalizeGenerationMetadata(f, art.Content, 2, t2, "bob")
		if !bytes.Equal(norm1, norm2) {
			t.Errorf("service %s output differed outside generation/generated_at/generated_by", f)
		}
	}
}

func countRegularFiles(t *testing.T, dir string) int {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			count++
		}
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return count
}
