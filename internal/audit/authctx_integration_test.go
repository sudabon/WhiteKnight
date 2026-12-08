package audit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

func TestIntegration_AuditMasksRegisteredAuthSecret(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newEnvelope(t)

	projectSvc := project.NewService(pool)
	auditStore := audit.NewStore(env)
	authctxSvc := authctx.NewService(pool, env, projectSvc, nil)
	masker := mask.New(authctxSvc)
	recorder := audit.NewRecorder(auditStore, masker)
	authctxSvc.SetAuditor(recorder)

	f := &fixture{
		pool:     pool,
		store:    auditStore,
		recorder: recorder,
		projects: projectSvc,
	}
	projectID := f.seedProject(t)

	const tokA = "tok-userA-001"
	if _, err := authctxSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(tokA),
	}); err != nil {
		t.Fatalf("Register userA: %v", err)
	}

	recordEcho := func() {
		t.Helper()
		in := exchangeInput(projectID)
		in.Response.Body = []byte(`{"leaked":"` + tokA + `"}`)
		if _, err := recorder.RecordExchange(ctx, pool, in); err != nil {
			t.Fatalf("RecordExchange: %v", err)
		}
	}

	// 1. Exchange recorded while userA is active.
	recordEcho()

	// 2. Delete userA and record another exchange echoing the deleted secret.
	if err := authctxSvc.Delete(ctx, projectID, "op-1", "userA"); err != nil {
		t.Fatalf("Delete userA: %v", err)
	}
	recordEcho()

	authn, err := auth.NewAuthenticator([]config.Operator{{
		ID:          "op-1",
		TokenSHA256: sha256.Sum256([]byte(apiToken)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	auditHandler := audit.NewHandler(auditStore, pool, masker)
	e := server.New(server.Deps{
		Logger:         server.NewLogger(&bytes.Buffer{}, 0),
		Auth:           authn,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){auditHandler.RegisterRoutes},
	})

	page := getPage(t, e, auditPath(projectID, "type=http_exchange"))
	if len(page.Events) != 2 {
		t.Fatalf("http_exchange events = %d, want 2", len(page.Events))
	}
	for i, ev := range page.Events {
		if strings.Contains(string(ev.Detail), tokA) {
			t.Fatalf("event %d detail leaked %q: %s", i, tokA, ev.Detail)
		}
		var detail map[string]any
		if err := json.Unmarshal(ev.Detail, &detail); err != nil {
			t.Fatal(err)
		}
		resp := as[map[string]any](t, detail["response"])
		if resp["body"] != `{"leaked":"****"}` {
			t.Fatalf("event %d response body = %v, want {\"leaked\":\"****\"}", i, resp["body"])
		}
	}
}
