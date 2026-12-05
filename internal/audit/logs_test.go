package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/audit"
)

func TestLogs_ContainNoSecrets(t *testing.T) {
	ctx := context.Background()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := newFixture(t, audit.WithLogger(logger))
	f.secrets.set("tok-userA-001")
	projectID := f.seedProject(t)

	in := exchangeInput(projectID)
	in.Request.Header = map[string][]string{"Authorization": {"Bearer abc123"}}
	in.Request.URL = "https://api.example.com/?owner=tok-userA-001"
	in.Response.Body = []byte(`{"token":"tok-userA-001"}`)

	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatal(err)
	}
	// Failure paths log; they must still not include values.
	if _, err := f.recorder.RecordExchange(ctx, failingDB{}, in); !errors.Is(err, audit.ErrRecordFailed) {
		t.Fatalf("expected failure, got %v", err)
	}
	bad := in
	bad.ScopeDecisionID = [16]byte{}
	if _, err := f.recorder.RecordExchange(ctx, f.pool, bad); !errors.Is(err, audit.ErrRecordFailed) {
		t.Fatalf("expected validation failure, got %v", err)
	}

	if logs.Len() == 0 {
		t.Fatal("no logs captured")
	}
	for _, secret := range []string{"abc123", "tok-userA-001"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("logs contain %q:\n%s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), `"event_id"`) {
		t.Fatalf("logs lack event_id:\n%s", logs.String())
	}
}
