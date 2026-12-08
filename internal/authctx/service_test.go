package authctx_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

type serviceFixture struct {
	pool       *pgxpool.Pool
	projectSvc *project.Service
	auditStore *audit.Store
	recorder   *audit.Recorder
	svc        *authctx.Service
}

func newServiceFixture(t *testing.T) *serviceFixture {
	t.Helper()
	pool := newPool(t)
	env := newEnvelope(t)
	projectSvc := project.NewService(pool)
	auditStore := audit.NewStore(env)
	svc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(auditStore, mask.New(svc))
	svc.SetAuditor(recorder)
	return &serviceFixture{
		pool:       pool,
		projectSvc: projectSvc,
		auditStore: auditStore,
		recorder:   recorder,
		svc:        svc,
	}
}

type failingAuditor struct{ err error }

func (f failingAuditor) RecordAuthContextChange(context.Context, audit.DBTX, audit.AuthContextChangeInput) (uuid.UUID, error) {
	return uuid.Nil, f.err
}

func TestService_Register(t *testing.T) {
	ctx := context.Background()

	t.Run("verifying_state_rejected_with_no_row_or_audit", func(t *testing.T) {
		f := newServiceFixture(t)
		pid := seedProject(t, f.pool, f.projectSvc)
		transitionProject(t, f.projectSvc, pid,
			project.StateInvestigating,
			project.StateAwaitingApproval,
			project.StateVerifying,
		)

		_, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
			Name:   "userA",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString("tok-userA-001"),
		})
		var invErr *authctx.ErrInvalidState
		if !errors.As(err, &invErr) || invErr.Current != project.StateVerifying {
			t.Fatalf("Register in verifying err = %v, want *ErrInvalidState(verifying)", err)
		}

		active, err := f.svc.List(ctx, pid)
		if err != nil || len(active) != 0 {
			t.Fatalf("active = %d, err = %v, want 0", len(active), err)
		}
		events, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeAuthContextChange}, Limit: 100})
		if err != nil || len(events) != 0 {
			t.Fatalf("audit events = %d, err = %v, want 0", len(events), err)
		}
	})

	t.Run("success_case_insensitive_dup_credential_dup_and_16_limit", func(t *testing.T) {
		f := newServiceFixture(t)
		pid := seedProject(t, f.pool, f.projectSvc)

		const tokA = "tok-userA-secret-001"
		created, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
			Name:           "userA",
			Kind:           authctx.KindBearer,
			Secret:         authctx.NewSecretString(tokA),
			KnownObjectIDs: map[string][]string{"order": {"1001"}},
		})
		if err != nil {
			t.Fatalf("Register userA: %v", err)
		}
		if created.Name != "userA" || created.CreatedBy != "alice" {
			t.Fatalf("created = %+v", created)
		}

		// Audit event recorded once, with no secret value anywhere.
		events, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeAuthContextChange}, Limit: 100})
		if err != nil {
			t.Fatalf("list audit: %v", err)
		}
		if len(events) != 1 {
			t.Fatalf("audit events = %d, want 1", len(events))
		}
		ev := events[0]
		if ev.Actor != audit.Operator("alice") {
			t.Errorf("actor = %+v, want operator alice", ev.Actor)
		}
		if strings.Contains(string(ev.Summary), tokA) || strings.Contains(string(ev.Detail), tokA) {
			t.Fatalf("audit event leaked secret: summary=%s detail=%s", ev.Summary, ev.Detail)
		}
		var detail map[string]any
		if unmarshalErr := json.Unmarshal(ev.Detail, &detail); unmarshalErr != nil {
			t.Fatalf("unmarshal detail: %v", unmarshalErr)
		}
		if detail["operation"] != "created" || detail["context_name"] != "userA" || detail["context_kind"] != "bearer" {
			t.Fatalf("detail = %+v", detail)
		}

		// Case-insensitive duplicate name -> ErrAlreadyExists.
		_, err = f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
			Name:   "usera",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString("tok-other-secret-002"),
		})
		if !errors.Is(err, authctx.ErrAlreadyExists) {
			t.Fatalf("duplicate name err = %v, want ErrAlreadyExists", err)
		}

		// Duplicate credential -> 422 with reason duplicate_credential.
		_, err = f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
			Name:   "userB",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString(tokA),
		})
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		foundDup := false
		for _, d := range ae.Details {
			if d.Field == "secret" && d.Reason == "duplicate_credential" {
				foundDup = true
			}
		}
		if !foundDup {
			t.Fatalf("details = %+v, want secret/duplicate_credential", ae.Details)
		}

		// Fill up to 16 active contexts; 17th must be rejected with 422.
		for i := 2; i <= authctx.MaxActiveContexts; i++ {
			_, err = f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
				Name:   fmt.Sprintf("ctx%02d", i),
				Kind:   authctx.KindBearer,
				Secret: authctx.NewSecretString(fmt.Sprintf("tok-unique-secret-%02d", i)),
			})
			if err != nil {
				t.Fatalf("register #%d: %v", i, err)
			}
		}
		_, err = f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
			Name:   "ctx17",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString("tok-unique-secret-17"),
		})
		_ = requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
	})
}

func TestService_Delete(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	// Deleting missing context returns ErrNotFound.
	if err := f.svc.Delete(ctx, pid, "bob", "ghost"); !errors.Is(err, authctx.ErrNotFound) {
		t.Fatalf("Delete(ghost) err = %v, want ErrNotFound", err)
	}

	// Deleting anonymous is rejected with 422.
	anonErr := f.svc.Delete(ctx, pid, "bob", "Anonymous")
	_ = requireAPIError(t, anonErr, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)

	// Register, delete, re-register same name.
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userB",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userB-first-001"),
	}); err != nil {
		t.Fatalf("Register first userB: %v", err)
	}

	if err := f.svc.Delete(ctx, pid, "bob", "userB"); err != nil {
		t.Fatalf("Delete userB: %v", err)
	}

	// Case mismatch on delete should not match anything (and userB is already deleted).
	if err := f.svc.Delete(ctx, pid, "bob", "userB"); !errors.Is(err, authctx.ErrNotFound) {
		t.Fatalf("second Delete(userB) err = %v, want ErrNotFound", err)
	}

	// Re-register with a new secret.
	second, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:           "userB",
		Kind:           authctx.KindAPIKey,
		HeaderName:     "X-API-Key",
		Secret:         authctx.NewSecretString("key-userB-second-002"),
		KnownObjectIDs: map[string][]string{"order": {"2001"}},
	})
	if err != nil {
		t.Fatalf("Re-register userB: %v", err)
	}

	active, err := f.svc.List(ctx, pid)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(active) != 1 || active[0].ID != second.ID || active[0].Kind != authctx.KindAPIKey {
		t.Fatalf("active = %+v, want only new userB", active)
	}

	// Verify deleted audit event has actor bob and name userB.
	events, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeAuthContextChange}, Limit: 100})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3 (created, deleted, created)", len(events))
	}
	delEv := events[1]
	if delEv.Actor != audit.Operator("bob") {
		t.Errorf("delete audit actor = %+v, want bob", delEv.Actor)
	}
	var delDetail map[string]any
	if err := json.Unmarshal(delEv.Detail, &delDetail); err != nil {
		t.Fatal(err)
	}
	if delDetail["operation"] != "deleted" || delDetail["context_name"] != "userB" {
		t.Fatalf("delete detail = %+v", delDetail)
	}
}

func TestService_HookReceivesEventInTx(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userA-001"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userB",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userB-002"),
	}); err != nil {
		t.Fatal(err)
	}

	transitionProject(t, f.projectSvc, pid,
		project.StateInvestigating,
		project.StateAwaitingApproval,
	)

	var (
		order     []string
		gotEvent  authctx.ChangeEvent
		namesInTx []string
	)
	f.svc.RegisterChangeHook(authctx.ChangeHookFunc(func(hookCtx context.Context, tx pgx.Tx, ev authctx.ChangeEvent) error {
		order = append(order, "first")
		gotEvent = ev
		infos, err := f.svc.PlanningInfo(hookCtx, tx, ev.ProjectID)
		if err != nil {
			return err
		}
		for _, info := range infos {
			namesInTx = append(namesInTx, info.Info.Name)
		}
		return nil
	}))
	f.svc.RegisterChangeHook(authctx.ChangeHookFunc(func(context.Context, pgx.Tx, authctx.ChangeEvent) error {
		order = append(order, "second")
		return nil
	}))

	if err := f.svc.Delete(ctx, pid, "bob", "userB"); err != nil {
		t.Fatalf("Delete userB in awaiting_approval: %v", err)
	}

	if diff := cmp.Diff([]string{"first", "second"}, order); diff != "" {
		t.Fatalf("hook call order mismatch (-want +got):\n%s", diff)
	}
	wantEv := authctx.ChangeEvent{
		ProjectID:    pid,
		Op:           "deleted",
		OperatorID:   "bob",
		Name:         "userB",
		Kind:         "bearer",
		ProjectState: project.StateAwaitingApproval,
	}
	if diff := cmp.Diff(wantEv, gotEvent); diff != "" {
		t.Fatalf("ChangeEvent mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"userA"}, namesInTx); diff != "" {
		t.Fatalf("PlanningInfo in hook Tx saw %v, want [userA]", namesInTx)
	}
}

func TestService_HookFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	boom := errors.New("replan failed")
	f.svc.RegisterChangeHook(authctx.ChangeHookFunc(func(context.Context, pgx.Tx, authctx.ChangeEvent) error {
		return boom
	}))

	_, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userA-001"),
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Register err = %v, want boom", err)
	}

	active, err := f.svc.List(ctx, pid)
	if err != nil || len(active) != 0 {
		t.Fatalf("active = %d, err = %v, want 0 (rolled back)", len(active), err)
	}
	events, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeAuthContextChange}, Limit: 100})
	if err != nil || len(events) != 0 {
		t.Fatalf("audit events = %d, err = %v, want 0 (rolled back)", len(events), err)
	}
}

func TestService_AuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newEnvelope(t)
	projectSvc := project.NewService(pool)
	pid := seedProject(t, pool, projectSvc)

	auditErr := fmt.Errorf("%w: disk full", audit.ErrRecordFailed)
	svc := authctx.NewService(pool, env, projectSvc, failingAuditor{err: auditErr})

	_, err := svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userA-001"),
	})
	if !errors.Is(err, audit.ErrRecordFailed) {
		t.Fatalf("Register err = %v, want audit.ErrRecordFailed", err)
	}

	active, err := svc.List(ctx, pid)
	if err != nil || len(active) != 0 {
		t.Fatalf("active = %d, err = %v, want 0 (rolled back)", len(active), err)
	}
}

func TestSecrets_IncludesDeleted(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	const (
		tokA = "tok-userA-deleted-001"
		tokB = "tok-userB-active-002"
	)
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(tokA),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Delete(ctx, pid, "alice", "userA"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userB",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(tokB),
	}); err != nil {
		t.Fatal(err)
	}

	secrets, err := f.svc.Secrets(ctx, pid)
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if !slices.Contains(secrets, tokA) || !slices.Contains(secrets, tokB) {
		t.Fatalf("Secrets = %v, want both deleted %q and active %q", secrets, tokA, tokB)
	}
}

func TestSecrets_DecryptFailureReturnsError(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	created, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userA-tampered-001"),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt the GCM authentication tag byte.
	if _, execErr := f.pool.Exec(ctx, `
		UPDATE auth_contexts
		SET secret_ciphertext = overlay(
			secret_ciphertext
			PLACING decode(lpad(to_hex(get_byte(secret_ciphertext, length(secret_ciphertext) - 1) # 255), 2, '0'), 'hex')
			FROM length(secret_ciphertext) FOR 1
		)
		WHERE id = $1`, created.ID,
	); execErr != nil {
		t.Fatalf("tamper ciphertext: %v", execErr)
	}

	secrets, err := f.svc.Secrets(ctx, pid)
	if err == nil {
		t.Fatalf("Secrets succeeded on tampered ciphertext: %v", secrets)
	}
	if secrets != nil {
		t.Fatalf("Secrets returned non-nil slice on error: %v", secrets)
	}
}

func TestPlanningInfo_DeterministicNoSecretsAndInTxVisibility(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	// Empty project returns empty slice.
	empty, err := f.svc.PlanningInfo(ctx, f.pool, pid)
	if err != nil {
		t.Fatalf("PlanningInfo(empty): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("PlanningInfo(empty) = %+v, want empty", empty)
	}

	const (
		tokA = "tok-userA-planning-001"
		tokB = "tok-userB-planning-002"
	)

	var seenInRegisterHook []authctx.PlanningInfo
	f.svc.RegisterChangeHook(authctx.ChangeHookFunc(func(hookCtx context.Context, tx pgx.Tx, ev authctx.ChangeEvent) error {
		infos, hookErr := f.svc.PlanningInfo(hookCtx, tx, ev.ProjectID)
		if hookErr != nil {
			return hookErr
		}
		seenInRegisterHook = infos
		return nil
	}))

	// Register userB first, then userA, to confirm ascending name ordering.
	if _, regErr := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:           "userB",
		Kind:           authctx.KindBearer,
		Secret:         authctx.NewSecretString(tokB),
		KnownObjectIDs: map[string][]string{"order": {"2001"}},
	}); regErr != nil {
		t.Fatal(regErr)
	}
	if _, regErr := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:           "userA",
		Kind:           authctx.KindBearer,
		Secret:         authctx.NewSecretString(tokA),
		KnownObjectIDs: map[string][]string{"order": {"1001"}},
	}); regErr != nil {
		t.Fatal(regErr)
	}

	info1, err := f.svc.PlanningInfo(ctx, f.pool, pid)
	if err != nil {
		t.Fatalf("PlanningInfo #1: %v", err)
	}
	info2, err := f.svc.PlanningInfo(ctx, f.pool, pid)
	if err != nil {
		t.Fatalf("PlanningInfo #2: %v", err)
	}
	if !reflect.DeepEqual(info1, info2) {
		t.Fatalf("PlanningInfo not deterministic:\n#1=%+v\n#2=%+v", info1, info2)
	}

	want := []authctx.PlanningInfo{
		{
			Info: checks.AuthContextInfo{
				Name:              "userA",
				CredentialHeaders: []string{"Authorization"},
				KnownObjectIDs:    map[string][]string{"order": {"1001"}},
			},
			Preview: []authctx.HeaderPreview{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}},
		},
		{
			Info: checks.AuthContextInfo{
				Name:              "userB",
				CredentialHeaders: []string{"Authorization"},
				KnownObjectIDs:    map[string][]string{"order": {"2001"}},
			},
			Preview: []authctx.HeaderPreview{{Name: "Authorization", Value: "Bearer {{auth:userB}}"}},
		},
	}
	if diff := cmp.Diff(want, info1); diff != "" {
		t.Fatalf("PlanningInfo mismatch (-want +got):\n%s", diff)
	}
	if !reflect.DeepEqual(want, seenInRegisterHook) {
		t.Fatalf("PlanningInfo inside hook Tx did not see uncommitted insert:\ngot=%+v\nwant=%+v", seenInRegisterHook, want)
	}

	rawJSON, err := json.Marshal(info1)
	if err != nil {
		t.Fatalf("json.Marshal(info1): %v", err)
	}
	for _, secret := range []string{tokA, tokB} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("PlanningInfo JSON leaked secret %q: %s", secret, rawJSON)
		}
	}
}
