package plan_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/plan"
)

var hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestPlanHash(t *testing.T) {
	reqs := []checks.PlannedRequest{
		{
			AuthCtx: "userA",
			Method:  "POST",
			URL:     "https://api.example.com/v1/orders",
			Headers: map[string]string{
				"X-Trace": "trace-1",
				"Accept":  "application/json",
			},
			Body: []byte(`{"item":"book"}`),
			Note: "create order as userA",
		},
		{
			AuthCtx: "anonymous",
			Method:  "GET",
			URL:     "https://api.example.com/v1/orders/1",
			Headers: map[string]string{},
			Body:    nil,
			Note:    "fetch order anonymously",
		},
	}

	creds := []plan.CredBinding{
		{
			AuthCtx: "userA",
			Headers: []plan.HeaderDisplay{
				{Name: "authorization", Value: "Bearer {{auth:userA}}"},
			},
		},
	}

	envBytes, err := plan.CanonicalEnvelope(reqs, creds)
	if err != nil {
		t.Fatalf("CanonicalEnvelope: %v", err)
	}
	gotHash, err := plan.Hash(reqs, creds)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !hex64Pattern.MatchString(gotHash) {
		t.Fatalf("Hash = %q, want 64 lowercase hex chars", gotHash)
	}

	// Verify against golden file (line 1: canonical envelope bytes, line 2: sha256 hex).
	goldenPath := filepath.Join("testdata", "plan_hash.golden")
	goldenRaw, err := os.ReadFile(goldenPath) // #nosec G304 -- Fixed testdata fixture path.
	if err != nil {
		t.Fatalf("read golden file %s: %v", goldenPath, err)
	}
	wantEnv, wantHash, ok := bytes.Cut(bytes.TrimRight(goldenRaw, "\n"), []byte("\n"))
	if !ok {
		t.Fatalf("malformed golden file %s", goldenPath)
	}
	if !bytes.Equal(envBytes, wantEnv) {
		t.Fatalf("canonical envelope mismatch:\ngot:  %s\nwant: %s", envBytes, wantEnv)
	}
	if gotHash != string(wantHash) {
		t.Fatalf("plan hash mismatch:\ngot:  %s\nwant: %s", gotHash, wantHash)
	}

	// Changing request body changes hash.
	reqsDiffBody := []checks.PlannedRequest{reqs[0], reqs[1]}
	reqsDiffBody[0].Body = []byte(`{"item":"pen"}`)
	diffBodyHash, err := plan.Hash(reqsDiffBody, creds)
	if err != nil {
		t.Fatalf("Hash(diff body): %v", err)
	}
	if diffBodyHash == gotHash {
		t.Fatalf("expected different hash when request body changes")
	}

	// Changing credential display header name changes hash.
	credsDiffHeader := []plan.CredBinding{
		{
			AuthCtx: "userA",
			Headers: []plan.HeaderDisplay{
				{Name: "X-API-Key", Value: "{{auth:userA}}"},
			},
		},
	}
	diffHeaderHash, err := plan.Hash(reqs, credsDiffHeader)
	if err != nil {
		t.Fatalf("Hash(diff header): %v", err)
	}
	if diffHeaderHash == gotHash {
		t.Fatalf("expected different hash when credential header name changes")
	}

	// Adding an unused auth context does not change hash.
	credsWithUnused := append(creds, plan.CredBinding{
		AuthCtx: "admin",
		Headers: []plan.HeaderDisplay{
			{Name: "Authorization", Value: "Bearer {{auth:admin}}"},
		},
	})
	withUnusedHash, err := plan.Hash(reqs, credsWithUnused)
	if err != nil {
		t.Fatalf("Hash(with unused ctx): %v", err)
	}
	if withUnusedHash != gotHash {
		t.Fatalf("unused context changed hash: got %s, want %s", withUnusedHash, gotHash)
	}

	// Different secret values with identical auth context metadata produce identical display and hash.
	preview1 := authctx.Preview(authctx.KindBearer, "userA", "", "")
	preview2 := authctx.Preview(authctx.KindBearer, "userA", "", "")
	creds1 := []plan.CredBinding{{AuthCtx: "userA", Headers: []plan.HeaderDisplay{{Name: preview1[0].Name, Value: preview1[0].Value}}}}
	creds2 := []plan.CredBinding{{AuthCtx: "userA", Headers: []plan.HeaderDisplay{{Name: preview2[0].Name, Value: preview2[0].Value}}}}
	h1, err := plan.Hash(reqs, creds1)
	if err != nil {
		t.Fatalf("Hash(creds1): %v", err)
	}
	h2, err := plan.Hash(reqs, creds2)
	if err != nil {
		t.Fatalf("Hash(creds2): %v", err)
	}
	if h1 != h2 || h1 != gotHash {
		t.Fatalf("identical metadata hashes differ: h1=%s h2=%s want=%s", h1, h2, gotHash)
	}

	// Envelope never contains raw secrets (sanity check).
	if strings.Contains(string(envBytes), "secret-token") {
		t.Fatalf("envelope leaked secret: %s", envBytes)
	}
}
