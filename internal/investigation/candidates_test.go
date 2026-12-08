package investigation_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestValidateCandidates(t *testing.T) {
	srcRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcRoot, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
		},
	}

	validCand := checks.Candidate{
		Class:     model.ClassBOLA,
		Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
		SourceRef: &model.SourceLocation{File: "main.go", Line: 2},
		Rationale: "no owner check",
		Tentative: model.SeverityHigh,
	}

	batch := investigation.ProposedBatch{
		CheckClass: model.ClassBOLA,
		Candidates: []checks.Candidate{
			validCand,
			// 1. Missing SourceRef
			{
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: nil,
				Rationale: "missing source",
				Tentative: model.SeverityMedium,
			},
			// 2. Class mismatch
			{
				Class:     model.ClassInjection,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "main.go", Line: 2},
				Rationale: "wrong class",
				Tentative: model.SeverityHigh,
			},
			// 3. Traversal outside source root
			{
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "../../etc/passwd", Line: 1},
				Rationale: "escape",
				Tentative: model.SeverityHigh,
			},
			// 4. Non-existent file inside source root
			{
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "does_not_exist.go", Line: 1},
				Rationale: "missing file",
				Tentative: model.SeverityHigh,
			},
			// 5. Unknown endpoint
			{
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "DELETE /nonexistent"},
				SourceRef: &model.SourceLocation{File: "main.go", Line: 2},
				Rationale: "bad endpoint",
				Tentative: model.SeverityHigh,
			},
			// 6. Empty rationale
			{
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "main.go", Line: 2},
				Rationale: "   ",
				Tentative: model.SeverityHigh,
			},
		},
	}

	merged, rejected := investigation.ValidateAndMergeCandidates(srcRoot, m, []investigation.ProposedBatch{batch})
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want 1 valid candidate", merged)
	}
	if merged[0].ID != checks.CandidateID(validCand) {
		t.Errorf("ID = %q, want %q", merged[0].ID, checks.CandidateID(validCand))
	}
	if len(rejected) != 6 {
		t.Fatalf("rejected = %d, want 6 (%+v)", len(rejected), rejected)
	}
	for _, w := range rejected {
		if w.Code != static.WarnCandidateRejected {
			t.Errorf("warning code = %q, want candidate_rejected", w.Code)
		}
		if w.Detail["class"] != string(model.ClassBOLA) {
			t.Errorf("warning detail class = %v, want bola", w.Detail["class"])
		}
		if reason, _ := w.Detail["reason"].(string); reason == "" {
			t.Errorf("warning detail missing reason: %+v", w.Detail)
		}
	}
}

func TestMergeCandidates(t *testing.T) {
	srcRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcRoot, "main.go"), []byte("package main\nfunc a() {}\nfunc b() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
		},
	}

	batches := []investigation.ProposedBatch{
		{
			CheckClass: model.ClassInjection,
			Candidates: []checks.Candidate{
				// Duplicate pair at same line & discriminator -> merge!
				{
					Class:         model.ClassInjection,
					Endpoint:      model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef:     &model.SourceLocation{File: "main.go", Line: 2},
					Discriminator: "id",
					Rationale:     "first rationale",
					Tentative:     model.SeverityLow,
					RuleIDs:       []string{"rule-b", "rule-a"},
				},
				{
					Class:         model.ClassInjection,
					Endpoint:      model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef:     &model.SourceLocation{File: "main.go", Line: 2},
					Discriminator: "id",
					Rationale:     "second rationale",
					Tentative:     model.SeverityCritical,
					RuleIDs:       []string{"rule-c", "rule-a"},
				},
				// Exact duplicate rationale -> not repeated.
				{
					Class:         model.ClassInjection,
					Endpoint:      model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef:     &model.SourceLocation{File: "main.go", Line: 2},
					Discriminator: "id",
					Rationale:     "first rationale",
					Tentative:     model.SeverityMedium,
					RuleIDs:       []string{"rule-b"},
				},
				// Different discriminator at same line -> NOT merged.
				{
					Class:         model.ClassInjection,
					Endpoint:      model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef:     &model.SourceLocation{File: "main.go", Line: 2},
					Discriminator: "category",
					Rationale:     "different param",
					Tentative:     model.SeverityHigh,
				},
				// Different line -> NOT merged.
				{
					Class:         model.ClassInjection,
					Endpoint:      model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef:     &model.SourceLocation{File: "main.go", Line: 3},
					Discriminator: "id",
					Rationale:     "line 3 rationale",
					Tentative:     model.SeverityMedium,
				},
			},
		},
	}

	m1, rej1 := investigation.ValidateAndMergeCandidates(srcRoot, m, batches)
	m2, rej2 := investigation.ValidateAndMergeCandidates(srcRoot, m, batches)
	if len(rej1) != 0 || len(rej2) != 0 {
		t.Fatalf("unexpected rejections: %+v %+v", rej1, rej2)
	}
	if len(m1) != 3 {
		t.Fatalf("merged count = %d, want 3 (%+v)", len(m1), m1)
	}

	// Deterministic IDs across two runs.
	for i := range m1 {
		if m1[i].ID != m2[i].ID {
			t.Errorf("candidate[%d] ID differed: %q vs %q", i, m1[i].ID, m2[i].ID)
		}
	}

	// Find the merged id/line-2 candidate.
	var foundMerged *checks.Candidate
	for i := range m1 {
		if m1[i].SourceRef.Line == 2 && m1[i].Discriminator == "id" {
			foundMerged = &m1[i]
		}
	}
	if foundMerged == nil {
		t.Fatalf("merged candidate not found in %+v", m1)
	}
	if foundMerged.Rationale != "first rationale\nsecond rationale" {
		t.Errorf("Rationale = %q, want ordered deduped concatenation", foundMerged.Rationale)
	}
	if foundMerged.Tentative != model.SeverityCritical {
		t.Errorf("Tentative = %q, want critical (max)", foundMerged.Tentative)
	}
	wantRules := []string{"rule-a", "rule-b", "rule-c"}
	if !slices.Equal(foundMerged.RuleIDs, wantRules) {
		t.Errorf("RuleIDs = %v, want %v", foundMerged.RuleIDs, wantRules)
	}
	if !strings.HasPrefix(foundMerged.ID, "injection_sqli-") {
		t.Errorf("ID = %q, want injection_sqli- prefix", foundMerged.ID)
	}
}
