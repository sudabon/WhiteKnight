package checks

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func exampleCandidate() Candidate {
	return Candidate{
		ID:        "check-supplied-id",
		Class:     model.ClassBOLA,
		Endpoint:  model.EndpointRef{ID: "GET /items"},
		SourceRef: &model.SourceLocation{File: "src/handler.go", Line: 2},
		Rationale: "Check the authorization policy of this endpoint",
		Tentative: model.SeverityLow,
	}
}

func exampleModel() *model.CanonicalModel {
	return &model.CanonicalModel{Endpoints: []model.Endpoint{{ID: "GET /items"}}}
}

func TestValidateCandidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(c *Candidate)
		want string
	}{
		{"valid", func(*Candidate) {}, ""},
		{"class mismatch", func(c *Candidate) { c.Class = model.ClassInjection }, "class"},
		{"missing endpoint", func(c *Candidate) { c.Endpoint.ID = "GET /missing" }, "endpoint"},
		{"source required", func(c *Candidate) { c.SourceRef = nil }, "SourceRef is required"},
		{"absolute file", func(c *Candidate) { c.SourceRef.File = "/etc/passwd" }, "SourceRef"},
		{"parent file", func(c *Candidate) { c.SourceRef.File = "../secret.go" }, "SourceRef"},
		{"invalid line", func(c *Candidate) { c.SourceRef.Line = 0 }, "line"},
		{"blank rationale", func(c *Candidate) { c.Rationale = " \t\n" }, "rationale"},
		{"missing severity", func(c *Candidate) { c.Tentative = "" }, "severity"},
		{"unknown severity", func(c *Candidate) { c.Tentative = "urgent" }, "severity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := exampleCandidate()
			tc.edit(&candidate)
			err := validateCandidate(candidate, model.ClassBOLA, exampleModel())
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("validateCandidate = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
}

func TestCandidateID(t *testing.T) {
	key := candidateIdentityOf(exampleCandidate())
	id := candidateID(key)
	if id != candidateID(candidateIdentityOf(exampleCandidate())) || len(id) != len("bola-")+16 || !strings.HasPrefix(id, "bola-") {
		t.Fatalf("candidateID = %q, want stable class-prefixed ID", id)
	}
	key.discriminator = "q"
	first := candidateID(key)
	key.discriminator = "name"
	if candidateID(key) == first {
		t.Error("candidateID did not distinguish discriminators")
	}
	key.endpointID, key.file = "abc", "de"
	first = candidateID(key)
	key.endpointID, key.file = "ab", "cde"
	if candidateID(key) == first {
		t.Error("candidateID did not distinguish field boundaries")
	}
}

type proposingCheck struct {
	metadataCheck
	propose func() ([]Candidate, error)
}

func (c *proposingCheck) Propose(_ context.Context, _ *model.CanonicalModel) ([]Candidate, error) {
	return c.propose()
}

func TestRunProposeDedup(t *testing.T) {
	first, duplicate, other := exampleCandidate(), exampleCandidate(), exampleCandidate()
	first.RuleIDs = []string{"rule-first"}
	duplicate.Rationale = "different rationale"
	duplicate.RuleIDs = []string{"rule-duplicate"}
	other.Discriminator = "second"
	check := &proposingCheck{
		metadataCheck: metadataCheck{class: model.ClassBOLA},
		propose:       func() ([]Candidate, error) { return []Candidate{first, duplicate, other}, nil },
	}
	got, err := RunPropose(t.Context(), check, exampleModel())
	if err != nil || len(got) != 2 {
		t.Fatalf("RunPropose = %+v, %v, want 2 candidates", got, err)
	}
	if got[0].ID >= got[1].ID {
		t.Errorf("IDs are not in ascending order: %q, %q", got[0].ID, got[1].ID)
	}
	for _, candidate := range got {
		if candidate.ID == first.ID {
			t.Errorf("RunPropose kept the check-supplied ID %q", candidate.ID)
		}
		if candidate.Discriminator == "" && (candidate.Rationale != first.Rationale || !slices.Equal(candidate.RuleIDs, first.RuleIDs)) {
			t.Errorf("duplicate did not retain the first candidate: %+v", candidate)
		}
	}
}

func TestRunProposeIDCollision(t *testing.T) {
	first, other := exampleCandidate(), exampleCandidate()
	other.SourceRef.Line++
	check := &proposingCheck{
		metadataCheck: metadataCheck{class: model.ClassBOLA},
		propose:       func() ([]Candidate, error) { return []Candidate{first, other}, nil },
	}
	got, err := runPropose(t.Context(), check, exampleModel(), func(candidateIdentity) string { return "bola-collision" })
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "ID collision") {
		t.Errorf("RunPropose = %+v, %v, want no candidates and a collision error", got, err)
	}
}

func TestRunProposeRejectsMixedCandidates(t *testing.T) {
	first, invalid := exampleCandidate(), exampleCandidate()
	invalid.SourceRef = nil
	check := &proposingCheck{
		metadataCheck: metadataCheck{class: model.ClassBOLA},
		propose:       func() ([]Candidate, error) { return []Candidate{first, invalid}, nil },
	}
	got, err := RunPropose(t.Context(), check, exampleModel())
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "bola") || !strings.Contains(err.Error(), "SourceRef") {
		t.Errorf("RunPropose = %+v, %v, want no candidates and a class-qualified validation error", got, err)
	}
}

func TestRunProposeRecoversPanic(t *testing.T) {
	check := &proposingCheck{
		metadataCheck: metadataCheck{class: model.ClassBOLA},
		propose:       func() ([]Candidate, error) { panic("plugin failure") },
	}
	got, err := RunPropose(t.Context(), check, exampleModel())
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "bola") || !strings.Contains(err.Error(), "panic") {
		t.Errorf("RunPropose = %+v, %v, want no candidates and a class-qualified panic error", got, err)
	}
}

func TestRunProposeWrapsCheckError(t *testing.T) {
	want := errors.New("plugin could not read its input")
	check := &proposingCheck{
		metadataCheck: metadataCheck{class: model.ClassBOLA},
		propose:       func() ([]Candidate, error) { return nil, want },
	}
	if got, err := RunPropose(t.Context(), check, exampleModel()); len(got) != 0 || !errors.Is(err, want) {
		t.Errorf("RunPropose = %+v, %v, want no candidates and wrapped check error", got, err)
	}
}
