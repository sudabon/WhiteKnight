package authctx_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestRepo_SecretEncryptedAtRest(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)

	repo := authctx.NewRepository(newEnvelope(t))
	const marker = "MARKER-UNIQUE-PLAINTEXT-TOKEN-001"

	rec := authctx.Context{
		ID:             uuid.New(),
		ProjectID:      projectID,
		Name:           "userA",
		Kind:           authctx.KindBearer,
		KnownObjectIDs: map[string][]string{"order": {"1001"}},
		CreatedBy:      "alice",
		CreatedAt:      project.Timestamp(time.Now().UTC()),
	}
	if err := repo.Insert(ctx, pool, rec, authctx.NewSecretString(marker)); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	var (
		id, projID, name, kind, createdBy string
		headerName, cookieName, delBy     *string
		knownRaw                          string
		ciphertext                        []byte
	)
	err := pool.QueryRow(ctx, `
		SELECT id::text, project_id::text, name, kind, header_name, cookie_name,
		       secret_ciphertext, known_object_ids::text, created_by, deleted_by
		FROM auth_contexts WHERE id = $1`, rec.ID,
	).Scan(&id, &projID, &name, &kind, &headerName, &cookieName, &ciphertext, &knownRaw, &createdBy, &delBy)
	if err != nil {
		t.Fatalf("raw select: %v", err)
	}

	for _, col := range []string{id, projID, name, kind, knownRaw, createdBy} {
		if strings.Contains(col, marker) {
			t.Fatalf("plaintext marker found in text column: %q", col)
		}
	}
	if bytes.Contains(ciphertext, []byte(marker)) {
		t.Fatalf("plaintext marker found in secret_ciphertext")
	}
}

func TestRepo_CiphertextSwapFailsDecrypt(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)

	repo := authctx.NewRepository(newEnvelope(t))
	now := project.Timestamp(time.Now().UTC())

	idA := uuid.New()
	idB := uuid.New()
	if err := repo.Insert(ctx, pool, authctx.Context{
		ID: idA, ProjectID: projectID, Name: "userA", Kind: authctx.KindBearer,
		CreatedBy: "alice", CreatedAt: now,
	}, authctx.NewSecretString("tok-userA-secret-001")); err != nil {
		t.Fatalf("insert userA: %v", err)
	}
	if err := repo.Insert(ctx, pool, authctx.Context{
		ID: idB, ProjectID: projectID, Name: "userB", Kind: authctx.KindBearer,
		CreatedBy: "alice", CreatedAt: now,
	}, authctx.NewSecretString("tok-userB-secret-002")); err != nil {
		t.Fatalf("insert userB: %v", err)
	}

	// Copy userA's ciphertext directly onto userB's row.
	if _, err := pool.Exec(ctx, `
		UPDATE auth_contexts
		SET secret_ciphertext = (SELECT secret_ciphertext FROM auth_contexts WHERE id = $1)
		WHERE id = $2`, idA, idB,
	); err != nil {
		t.Fatalf("swap ciphertext: %v", err)
	}

	if _, err := repo.ListActiveWithSecrets(ctx, pool, projectID); !errors.Is(err, crypto.ErrAuthFailed) {
		t.Fatalf("ListActiveWithSecrets after swap err = %v, want crypto.ErrAuthFailed", err)
	}
	if _, err := repo.ListAllSecrets(ctx, pool, projectID); !errors.Is(err, crypto.ErrAuthFailed) {
		t.Fatalf("ListAllSecrets after swap err = %v, want crypto.ErrAuthFailed", err)
	}
}

func TestRepo_ListActiveSorted(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)

	repo := authctx.NewRepository(newEnvelope(t))
	now := time.Now().UTC()

	// Insert in unsorted order including uppercase vs lowercase to verify ASCII byte order.
	for _, name := range []string{"userB", "svc", "Admin", "deletedCtx", "userA"} {
		if err := repo.Insert(ctx, pool, authctx.Context{
			ID:        uuid.New(),
			ProjectID: projectID,
			Name:      name,
			Kind:      authctx.KindBearer,
			CreatedBy: "alice",
			CreatedAt: project.Timestamp(now),
		}, authctx.NewSecretString("tok-secret-"+name)); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
	}

	if _, err := repo.SoftDelete(ctx, pool, projectID, "deletedCtx", "alice", now.Add(time.Second)); err != nil {
		t.Fatalf("SoftDelete: %v", err)
	}

	active, err := repo.ListActive(ctx, pool, projectID)
	if err != nil {
		t.Fatalf("ListActive: %v", err)
	}
	gotNames := make([]string, len(active))
	for i, c := range active {
		gotNames[i] = c.Name
	}
	// ASCII byte order: 'A' (0x41) < 's' (0x73) < 'u' (0x75), 'userA' < 'userB'.
	wantNames := []string{"Admin", "svc", "userA", "userB"}
	if diff := cmp.Diff(wantNames, gotNames); diff != "" {
		t.Fatalf("ListActive order mismatch (-want +got):\n%s", diff)
	}
}
