package audit_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/db"
)

func TestRecorder_MasksBeforePersist(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.secrets.set("tok-userA-001")
	projectID := f.seedProject(t)

	in := exchangeInput(projectID)
	in.Request.URL = "https://api.example.com/orders?owner=tok-userA-001&access_token=qq1&page=2"
	in.Request.Header = map[string][]string{
		"Authorization": {"Bearer abc123"},
		"Cookie":        {"sid=xyz"},
		"X-Trace":       {"t-1"},
	}
	in.Response.Header = map[string][]string{"Set-Cookie": {"sid=xyz; Path=/"}}
	in.Response.Body = []byte(`{"token":"tok-userA-001","name":"alice"}`)
	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatalf("RecordExchange: %v", err)
	}

	events := f.list(t, projectID)
	if len(events) != 1 {
		t.Fatalf("got %d events", len(events))
	}
	stored := string(events[0].Detail) + string(events[0].Summary)
	for _, secret := range []string{"abc123", "sid=xyz", "xyz", "tok-userA-001", "qq1"} {
		if strings.Contains(stored, secret) {
			t.Fatalf("stored event contains %q: %s", secret, stored)
		}
	}
	detail := decodeJSON(t, events[0].Detail)
	req := as[map[string]any](t, detail["request"])
	headers := as[map[string]any](t, req["headers"])
	if got := as[[]any](t, headers["Authorization"])[0]; got != "****" {
		t.Fatalf("Authorization = %v", got)
	}
	if got := as[[]any](t, headers["X-Trace"])[0]; got != "t-1" {
		t.Fatalf("X-Trace = %v", got)
	}
	if got := req["url"]; got != "https://api.example.com/orders?owner=****&access_token=****&page=2" {
		t.Fatalf("url = %v", got)
	}
	resp := as[map[string]any](t, detail["response"])
	if got := resp["body"]; got != `{"token":"****","name":"alice"}` {
		t.Fatalf("response body = %v", got)
	}
	if resp["body_encoding"] != "utf8" || resp["body_truncated"] != false {
		t.Fatalf("response body metadata = %v", resp)
	}
	summary := decodeJSON(t, events[0].Summary)
	if summary["status"] != float64(201) || summary["method"] != "POST" || summary["host"] != "api.example.com" ||
		summary["attempt"] != float64(1) || summary["scope_decision_id"] != in.ScopeDecisionID.String() {
		t.Fatalf("summary = %v", summary)
	}
	if _, ok := summary["duration_ms"]; !ok {
		t.Fatalf("summary lacks duration_ms: %v", summary)
	}
}

func TestRecorder_CompressedBodyDecodedAndMasked(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.secrets.set("tok-userA-001")
	projectID := f.seedProject(t)

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(`{"token":"tok-userA-001"}`))
	_ = zw.Close()

	in := exchangeInput(projectID)
	in.Response.Header = map[string][]string{"Content-Encoding": {"gzip"}}
	in.Response.Body = buf.Bytes()
	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatal(err)
	}
	resp := as[map[string]any](t, decodeJSON(t, f.list(t, projectID)[0].Detail)["response"])
	if resp["body"] != `{"token":"****"}` || resp["content_decoded"] != "gzip" {
		t.Fatalf("response = %v", resp)
	}
}

func TestRecorder_BodyStorageLimit(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, audit.WithMaxBodyBytes(16))
	projectID := f.seedProject(t)

	in := exchangeInput(projectID)
	in.Response.Body = bytes.Repeat([]byte("a"), 64)
	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatal(err)
	}
	resp := as[map[string]any](t, decodeJSON(t, f.list(t, projectID)[0].Detail)["response"])
	if resp["body"] != strings.Repeat("a", 16) || resp["body_truncated"] != true {
		t.Fatalf("response = %v", resp)
	}
}

func TestRecorder_RollbackDiscardsEvent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	errAbort := errors.New("abort approval")
	err := db.WithTx(ctx, f.pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := f.recorder.RecordApproval(ctx, tx, audit.ApprovalInput{
			ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.ApprovalGranted,
			Candidates: []audit.ApprovalCandidate{{ID: "c-1", PlanHash: "h1"}},
		}); err != nil {
			return err
		}
		return errAbort
	})
	if !errors.Is(err, errAbort) {
		t.Fatalf("WithTx = %v", err)
	}
	if n := f.countEvents(t); n != 0 {
		t.Fatalf("event count after rollback = %d, want 0", n)
	}

	// The same call committed persists the approval with its fields.
	err = db.WithTx(ctx, f.pool, func(ctx context.Context, tx pgx.Tx) error {
		_, recErr := f.recorder.RecordApproval(ctx, tx, audit.ApprovalInput{
			ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.ApprovalGranted,
			Candidates: []audit.ApprovalCandidate{{ID: "c-1", PlanHash: "h1", Destructive: true, DestructiveConfirmed: true}},
		})
		return recErr
	})
	if err != nil {
		t.Fatal(err)
	}
	events := f.list(t, projectID, audit.TypeApproval)
	if len(events) != 1 || events[0].Actor != audit.Operator("op-1") {
		t.Fatalf("approval events = %+v", events)
	}
	detail := decodeJSON(t, events[0].Detail)
	cand := as[map[string]any](t, as[[]any](t, detail["candidates"])[0])
	if cand["id"] != "c-1" || cand["plan_hash"] != "h1" || cand["destructive_confirmed"] != true || detail["operation"] != "granted" {
		t.Fatalf("approval detail = %v", detail)
	}

	// invalidated is accepted as an operation.
	if _, err := f.recorder.RecordApproval(ctx, f.pool, audit.ApprovalInput{
		ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.ApprovalInvalidated, Classes: []string{"bola"},
	}); err != nil {
		t.Fatalf("invalidated approval: %v", err)
	}
}

func TestRecorder_AuthContextChangeHasNoSecret(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	// The input type has no field that could carry a credential.
	typ := reflect.TypeFor[audit.AuthContextChangeInput]()
	for i := range typ.NumField() {
		name := strings.ToLower(typ.Field(i).Name)
		for _, banned := range []string{"secret", "token", "credential", "password", "value"} {
			if strings.Contains(name, banned) {
				t.Fatalf("AuthContextChangeInput has field %s", typ.Field(i).Name)
			}
		}
	}

	// The credential is registered as a project secret (#9), but never passed to the recorder.
	const credential = "secret-token-B"
	f.secrets.set(credential)
	if _, err := f.recorder.RecordAuthContextChange(ctx, f.pool, audit.AuthContextChangeInput{
		ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.AuthContextCreated,
		ContextName: "userB", ContextKind: "bearer",
	}); err != nil {
		t.Fatal(err)
	}
	events := f.list(t, projectID, audit.TypeAuthContextChange)
	if len(events) != 1 {
		t.Fatalf("got %d events", len(events))
	}
	all := string(events[0].Summary) + string(events[0].Detail)
	if strings.Contains(all, credential) {
		t.Fatalf("event contains credential: %s", all)
	}
	summary := decodeJSON(t, events[0].Summary)
	if summary["context_name"] != "userB" || summary["context_kind"] != "bearer" || summary["operation"] != "created" {
		t.Fatalf("summary = %v", summary)
	}
	if _, err := f.recorder.RecordAuthContextChange(ctx, f.pool, audit.AuthContextChangeInput{
		ProjectID: projectID, Actor: audit.System(), Operation: audit.AuthContextCreated, ContextName: "x", ContextKind: "bearer",
	}); !errors.Is(err, audit.ErrRecordFailed) {
		t.Fatalf("system auth context change error = %v", err)
	}
}

func TestRecorder_FailureIsErrRecordFailed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	t.Run("insert_failure", func(t *testing.T) {
		_, err := f.recorder.RecordExchange(ctx, failingDB{}, exchangeInput(projectID))
		if !errors.Is(err, audit.ErrRecordFailed) {
			t.Fatalf("error = %v, want ErrRecordFailed", err)
		}
	})
	t.Run("unknown_project", func(t *testing.T) {
		_, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(uuid.New()))
		if !errors.Is(err, audit.ErrRecordFailed) {
			t.Fatalf("error = %v, want ErrRecordFailed", err)
		}
	})
	t.Run("secret_source_failure", func(t *testing.T) {
		f.secrets.mu.Lock()
		f.secrets.err = errors.New("vault down")
		f.secrets.mu.Unlock()
		defer func() {
			f.secrets.mu.Lock()
			f.secrets.err = nil
			f.secrets.mu.Unlock()
		}()
		_, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID))
		if !errors.Is(err, audit.ErrRecordFailed) {
			t.Fatalf("error = %v, want ErrRecordFailed", err)
		}
	})
	if n := f.countEvents(t); n != 0 {
		t.Fatalf("event count = %d, want 0", n)
	}
}

func TestRecorder_ToolInvocationStartedFinished(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.secrets.set("tok-userA-001")
	projectID := f.seedProject(t)

	invocation := uuid.NewString()
	if _, err := f.recorder.RecordToolStarted(ctx, f.pool, audit.ToolStartedInput{
		ProjectID: projectID, Actor: audit.System(), InvocationID: invocation, Tool: "semgrep",
		Args:    []string{"--config", "rules.yml", "--header", "Authorization: tok-userA-001"},
		WorkDir: "/var/lib/whiteknight/sources/p",
	}); err != nil {
		t.Fatalf("RecordToolStarted: %v", err)
	}
	if _, err := f.recorder.RecordToolFinished(ctx, f.pool, audit.ToolFinishedInput{
		ProjectID: projectID, Actor: audit.System(), InvocationID: invocation, Tool: "semgrep",
		ExitCode: 0, Duration: 1500 * time.Millisecond,
	}); err != nil {
		t.Fatalf("RecordToolFinished: %v", err)
	}

	events := f.list(t, projectID, audit.TypeToolInvocation)
	if len(events) != 2 {
		t.Fatalf("got %d events", len(events))
	}
	started := decodeJSON(t, events[0].Detail)
	finished := decodeJSON(t, events[1].Detail)
	if started["phase"] != "started" || finished["phase"] != "finished" {
		t.Fatalf("phases = %v, %v", started["phase"], finished["phase"])
	}
	if started["invocation_id"] != invocation || finished["invocation_id"] != invocation {
		t.Fatalf("invocation ids differ")
	}
	args, _ := json.Marshal(started["args"])
	if strings.Contains(string(args), "tok-userA-001") || !strings.Contains(string(args), "Authorization: ****") {
		t.Fatalf("args not masked: %s", args)
	}
	if started["work_dir"] != "/var/lib/whiteknight/sources/p" {
		t.Fatalf("work_dir = %v", started["work_dir"])
	}
	if finished["exit_code"] != float64(0) || finished["duration_ms"] != float64(1500) ||
		finished["timed_out"] != false || finished["killed"] != false {
		t.Fatalf("finished = %v", finished)
	}
}

func TestRecorder_ToolStartedFailureReturnsError(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	started := false
	_, err := f.recorder.RecordToolStarted(ctx, failingDB{}, audit.ToolStartedInput{
		ProjectID: projectID, Actor: audit.System(), InvocationID: "inv-1", Tool: "semgrep",
	})
	if err == nil {
		started = true // a caller would start the tool only here
	}
	if !errors.Is(err, audit.ErrRecordFailed) || started {
		t.Fatalf("RecordToolStarted error = %v, started = %v", err, started)
	}
}

func TestRecorder_ToolAttributes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.secrets.set("tok-userA-001")
	projectID := f.seedProject(t)

	if _, err := f.recorder.RecordToolFinished(ctx, f.pool, audit.ToolFinishedInput{
		ProjectID: projectID, Actor: audit.System(), InvocationID: "inv-1", Tool: "semgrep",
		Attributes: map[string]any{
			"version":       "1.90.0",
			"rules_digest":  "sha256:abc",
			"finding_count": 12,
			"ratio":         0.5,
			"partial":       false,
			"note":          "ran as tok-userA-001",
		},
	}); err != nil {
		t.Fatalf("RecordToolFinished: %v", err)
	}
	attrs := as[map[string]any](t, decodeJSON(t, f.list(t, projectID)[0].Detail)["attributes"])
	if attrs["version"] != "1.90.0" || attrs["finding_count"] != float64(12) || attrs["ratio"] != 0.5 || attrs["partial"] != false {
		t.Fatalf("attributes = %v", attrs)
	}
	if attrs["note"] != "ran as ****" {
		t.Fatalf("string attribute not masked: %v", attrs["note"])
	}

	for name, value := range map[string]any{
		"nested_map":   map[string]any{"a": 1},
		"nested_slice": []string{"a"},
		"nil":          nil,
		"struct":       struct{}{},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.recorder.RecordToolStarted(ctx, f.pool, audit.ToolStartedInput{
				ProjectID: projectID, Actor: audit.System(), InvocationID: "inv-2", Tool: "semgrep",
				Attributes: map[string]any{"bad": value},
			})
			if !errors.Is(err, audit.ErrInvalidEvent) {
				t.Fatalf("error = %v, want ErrInvalidEvent", err)
			}
		})
	}
}
