package statictest_test

import (
	"path/filepath"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
)

func TestStatictestHelpers(t *testing.T) {
	sampleRule := static.RuleFile{
		Name: "sample_sqli.yaml",
		Content: []byte(`rules:
  - id: sample-go-sqli-taint
    mode: taint
    languages: [go]
    severity: ERROR
    message: SQL string concatenation from echo Param
    metadata:
      whiteknight:
        class: injection_sqli
        sink_kind: sql_query
    pattern-sources:
      - pattern: $C.Param(...)
    pattern-sinks:
      - pattern: $DB.Query($Q)
`),
	}

	if err := statictest.ValidateWithSemgrep(t, []static.RuleFile{sampleRule}); err != nil {
		t.Fatalf("ValidateWithSemgrep valid rule failed: %v", err)
	}

	flows := statictest.Run(t, []static.RuleFile{sampleRule}, filepath.Join("testdata", "sample"))
	if len(flows) != 1 {
		t.Fatalf("flows = %+v, want 1", flows)
	}
	df := flows[0]
	if df.Class != model.ClassInjection || df.RuleID != "sample-go-sqli-taint" {
		t.Errorf("unexpected flow metadata: %+v", df)
	}
	if df.Sink.File != "main.go" || df.Sink.Line != 11 {
		t.Errorf("sink = %+v, want main.go:11", df.Sink)
	}
	if df.Source.Kind != model.SourceKindPath || df.Source.Name != "id" {
		t.Errorf("source = %+v, want path/id", df.Source)
	}

	// Invalid Semgrep pattern must be rejected by ValidateWithSemgrep.
	badRule := static.RuleFile{
		Name: "bad_pattern.yaml",
		Content: []byte(`rules:
  - id: bad-go-pattern
    mode: search
    languages: [go]
    severity: ERROR
    message: invalid syntax
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: "func ((((invalid"
`),
	}
	if err := statictest.ValidateWithSemgrep(t, []static.RuleFile{badRule}); err == nil {
		t.Fatal("ValidateWithSemgrep succeeded on invalid Semgrep pattern, want error")
	}
}
