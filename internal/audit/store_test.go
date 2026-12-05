package audit_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sudabon/whiteknight/internal/audit"
)

func TestAuditMigration_AppendOnly(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	id, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID))
	if err != nil {
		t.Fatalf("insert via recorder: %v", err)
	}

	snapshot := func() string {
		var row string
		if err := f.pool.QueryRow(ctx, `SELECT t::text FROM audit_events t WHERE id = $1`, id).Scan(&row); err != nil {
			t.Fatalf("snapshot row: %v", err)
		}
		return row
	}
	before := snapshot()

	for name, stmt := range map[string]string{
		"update":   `UPDATE audit_events SET summary = '{}'::jsonb WHERE id = '` + id.String() + `'`,
		"delete":   `DELETE FROM audit_events WHERE id = '` + id.String() + `'`,
		"truncate": `TRUNCATE audit_events`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.pool.Exec(ctx, stmt)
			if err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Fatalf("%s error = %v, want append-only rejection", name, err)
			}
		})
	}

	if after := snapshot(); after != before {
		t.Fatalf("row changed:\nbefore %s\nafter  %s", before, after)
	}
	if n := f.countEvents(t); n != 1 {
		t.Fatalf("event count = %d, want 1", n)
	}
}

func TestStore_DetailEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	const marker = "MARKER-7f3a9c-unique"
	in := exchangeInput(projectID)
	in.Response.Body = []byte(`{"note":"` + marker + `"}`)
	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatalf("RecordExchange: %v", err)
	}

	rows, err := f.pool.Query(ctx, `
		SELECT seq::text, id::text, project_id::text, type, occurred_at::text, actor_kind,
		       coalesce(actor_id, ''), summary::text, encode(detail_ciphertext, 'escape'),
		       encode(detail_ciphertext, 'hex'), detail_key_id
		FROM audit_events`)
	if err != nil {
		t.Fatalf("query raw rows: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			t.Fatalf("values: %v", err)
		}
		for i, v := range values {
			if s, ok := v.(string); ok && strings.Contains(s, marker) {
				t.Fatalf("column %d contains the plaintext marker", i)
			}
		}
		if values[10] != "audit-k1" {
			t.Fatalf("detail_key_id = %v, want audit-k1", values[10])
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	events := f.list(t, projectID)
	if len(events) != 1 || events[0].DetailErr != nil {
		t.Fatalf("events = %+v", events)
	}
	if !strings.Contains(string(events[0].Detail), marker) {
		t.Fatalf("decrypted detail lacks marker: %s", events[0].Detail)
	}
}

func TestStore_CiphertextSwapFailsDecrypt(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	first, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID))
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID))
	if err != nil {
		t.Fatal(err)
	}

	// Bypass the append-only trigger as a superuser to simulate tampering at rest.
	conn, err := f.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	if _, err := conn.Exec(ctx, `
		UPDATE audit_events SET detail_ciphertext = (SELECT detail_ciphertext FROM audit_events WHERE id = $1)
		WHERE id = $2`, first, second); err != nil {
		t.Fatalf("swap ciphertext: %v", err)
	}
	if _, err := conn.Exec(ctx, `SET session_replication_role = origin`); err != nil {
		t.Fatal(err)
	}

	events := f.list(t, projectID)
	if len(events) != 2 {
		t.Fatalf("got %d events", len(events))
	}
	for _, ev := range events {
		switch ev.ID {
		case first:
			if ev.DetailErr != nil {
				t.Fatalf("untouched event failed to decrypt: %v", ev.DetailErr)
			}
		case second:
			if !errors.Is(ev.DetailErr, audit.ErrDecryptionFailed) || ev.Detail != nil {
				t.Fatalf("moved ciphertext decrypted: err=%v detail=%s", ev.DetailErr, ev.Detail)
			}
		}
	}
}

func TestStore_ListFilters(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := base
	f := newFixture(t, audit.WithClock(func() time.Time { return now }))
	projectID := f.seedProject(t)

	for i := range 4 {
		now = base.Add(time.Duration(i) * time.Hour)
		if _, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.recorder.RecordScopeDecision(ctx, f.pool, audit.ScopeDecisionInput{
			ProjectID: projectID, Actor: audit.System(), Allowed: true, Method: "GET", Host: "api.example.com", Hop: 1, Attempt: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	since := base.Add(time.Hour)
	until := base.Add(3 * time.Hour)
	events, err := f.store.List(ctx, f.pool, audit.ListFilter{
		ProjectID: projectID, Types: []audit.EventType{audit.TypeScopeDecision}, Since: &since, Until: &until, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	for i, ev := range events {
		if ev.Type != audit.TypeScopeDecision || ev.OccurredAt.Before(since) || !ev.OccurredAt.Before(until) {
			t.Fatalf("unexpected event %+v", ev)
		}
		if i > 0 && ev.Seq <= events[i-1].Seq {
			t.Fatalf("events not in seq order")
		}
	}

	other, err := f.store.List(ctx, f.pool, audit.ListFilter{ProjectID: uuid.New(), Limit: 10})
	if err != nil || len(other) != 0 {
		t.Fatalf("other project events = %v, %v", other, err)
	}
}

func TestAuditMigration_Down(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 20261205000003); err != nil {
		t.Fatalf("down: %v", err)
	}
	var tableExists, funcExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit_events') IS NOT NULL, to_regproc('audit_events_reject_mutation') IS NOT NULL`).Scan(&tableExists, &funcExists); err != nil {
		t.Fatal(err)
	}
	if tableExists || funcExists {
		t.Fatalf("after down: table=%v function=%v", tableExists, funcExists)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit_events') IS NOT NULL`).Scan(&tableExists); err != nil || !tableExists {
		t.Fatalf("after up: table=%v err=%v", tableExists, err)
	}
}
