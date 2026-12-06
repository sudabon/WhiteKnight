package sqli_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
)

func searchModel(flows []model.DataFlow) *model.CanonicalModel {
	return &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{
				ID:           "GET /products/search",
				Method:       model.MethodGet,
				PathTemplate: "/products/search",
				Params: []model.Param{
					{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
				},
				AuthRequired: model.AuthRequirement{Status: model.AuthStatusNone, Origin: model.AuthOriginOperation},
			},
		},
		DataFlows: flows,
	}
}

func TestProposeFromDataFlow(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())

	// Synthetic model mirroring go-echo vulnerable.
	m := searchModel([]model.DataFlow{
		{
			ID:         "df-1",
			Class:      model.ClassInjection,
			RuleID:     "wk-sqli-go-database-sql",
			EndpointID: "GET /products/search",
			Sink:       model.SourceLocation{File: "main.go", Line: 164, EndLine: 165},
			SinkKind:   "sql_query",
			Source: model.DataFlowSource{
				Kind:     model.SourceKindQuery,
				Name:     "category",
				Location: &model.SourceLocation{File: "main.go", Line: 160},
			},
		},
	})

	cands, err := checks.RunPropose(t.Context(), chk, m)
	if err != nil {
		t.Fatalf("RunPropose: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("got %d candidates, want 1: %+v", len(cands), cands)
	}
	c := cands[0]
	if c.Class != model.ClassInjection {
		t.Errorf("Class = %q, want %q", c.Class, model.ClassInjection)
	}
	if c.Endpoint.ID != "GET /products/search" {
		t.Errorf("Endpoint.ID = %q, want GET /products/search", c.Endpoint.ID)
	}
	if c.Discriminator != "query:category" {
		t.Errorf("Discriminator = %q, want query:category", c.Discriminator)
	}
	if c.SourceRef == nil || c.SourceRef.File != "main.go" || c.SourceRef.Line != 164 {
		t.Errorf("SourceRef = %+v, want main.go:164", c.SourceRef)
	}
	if c.Tentative != model.SeverityHigh {
		t.Errorf("Tentative = %q, want high", c.Tentative)
	}
	for _, wantSub := range []string{"wk-sqli-go-database-sql", "query:category", "main.go:164"} {
		if !strings.Contains(c.Rationale, wantSub) {
			t.Errorf("Rationale %q missing %q", c.Rationale, wantSub)
		}
	}

	// Also verify against the analyzed go-echo vulnerable target when Semgrep is available.
	t.Run("go_echo_vulnerable_target", func(t *testing.T) {
		manifest := loadManifest(t)
		for _, target := range manifest.Targets {
			if target.ID != "go-echo-vulnerable" {
				continue
			}
			res := analyzeTarget(t, target)
			got, err := checks.RunPropose(t.Context(), chk, res.Model)
			if err != nil {
				t.Fatalf("RunPropose(go-echo-vulnerable): %v", err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d candidates, want 1: %+v", len(got), got)
			}
			exp := target.sqliExpected()
			if got[0].Endpoint.ID != "GET /products/search" ||
				got[0].Discriminator != "query:category" ||
				got[0].SourceRef.File != exp.Sink.File ||
				got[0].SourceRef.Line != exp.Sink.Line {
				t.Errorf("candidate = %+v, want GET /products/search query:category at %s:%d",
					got[0], exp.Sink.File, exp.Sink.Line)
			}
		}
	})
}

func TestProposeExpandUnknownSource(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())

	ep := model.Endpoint{
		ID:           "GET /items/{id}",
		Method:       model.MethodGet,
		PathTemplate: "/items/{id}",
		Params: []model.Param{
			{Name: "id", In: model.ParamInPath, Type: model.TypeString, Required: true},
			{Name: "q", In: model.ParamInQuery, Type: model.TypeString, Required: false},
			{Name: "X-Filter", In: model.ParamInHeader, Type: model.TypeString, Required: false},
			{Name: "session", In: model.ParamInCookie, Type: model.TypeString, Required: false},
			{Name: "payload", In: model.ParamInBody, Type: model.TypeString, Required: false},
		},
	}

	t.Run("unknown_source", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{ep},
			DataFlows: []model.DataFlow{
				{
					ID:         "df-unk",
					Class:      model.ClassInjection,
					RuleID:     "wk-sqli-python-dbapi",
					EndpointID: ep.ID,
					Sink:       model.SourceLocation{File: "app.py", Line: 42},
					Source:     model.DataFlowSource{Kind: model.SourceKindUnknown},
				},
			},
		}
		cands, err := checks.RunPropose(t.Context(), chk, m)
		if err != nil {
			t.Fatalf("RunPropose: %v", err)
		}
		var discs []string
		for _, c := range cands {
			discs = append(discs, c.Discriminator)
			if !strings.Contains(c.Rationale, "入力元を特定できなかった") {
				t.Errorf("candidate %s Rationale missing unknown-source explanation: %q", c.Discriminator, c.Rationale)
			}
		}
		slices.Sort(discs)
		want := []string{"cookie:session", "header:X-Filter", "path:id", "query:q"}
		if !slices.Equal(discs, want) {
			t.Errorf("discriminators = %v, want %v", discs, want)
		}
	})

	t.Run("name_mismatch_source", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{ep},
			DataFlows: []model.DataFlow{
				{
					ID:         "df-mis",
					Class:      model.ClassInjection,
					RuleID:     "wk-sqli-go-database-sql",
					EndpointID: ep.ID,
					Sink:       model.SourceLocation{File: "main.go", Line: 50},
					Source:     model.DataFlowSource{Kind: model.SourceKindQuery, Name: "nonexistent"},
				},
			},
		}
		cands, err := checks.RunPropose(t.Context(), chk, m)
		if err != nil {
			t.Fatalf("RunPropose: %v", err)
		}
		var discs []string
		for _, c := range cands {
			discs = append(discs, c.Discriminator)
			if !strings.Contains(c.Rationale, "入力元を特定できなかった") {
				t.Errorf("candidate %s Rationale missing mismatch explanation: %q", c.Discriminator, c.Rationale)
			}
		}
		slices.Sort(discs)
		want := []string{"cookie:session", "header:X-Filter", "path:id", "query:q"}
		if !slices.Equal(discs, want) {
			t.Errorf("discriminators = %v, want %v", discs, want)
		}
	})
}

func TestProposeSkipsUnattributed(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	m := searchModel([]model.DataFlow{
		{
			ID:         "df-unattr",
			Class:      model.ClassInjection,
			RuleID:     "wk-sqli-go-database-sql",
			EndpointID: "",
			Sink:       model.SourceLocation{File: "helper.go", Line: 20},
			Source:     model.DataFlowSource{Kind: model.SourceKindQuery, Name: "category"},
		},
	})
	cands, err := checks.RunPropose(t.Context(), chk, m)
	if err != nil {
		t.Fatalf("RunPropose: %v", err)
	}
	if len(cands) != 0 {
		t.Errorf("got %d candidates for unattributed flow, want 0: %+v", len(cands), cands)
	}
}

func TestProposeFixedEmpty(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())

	// Empty-flow model.
	cands, err := checks.RunPropose(t.Context(), chk, searchModel(nil))
	if err != nil {
		t.Fatalf("RunPropose(empty): %v", err)
	}
	if len(cands) != 0 {
		t.Fatalf("got %d candidates, want 0", len(cands))
	}

	// Real go-echo fixed target when Semgrep is available.
	t.Run("go_echo_fixed_target", func(t *testing.T) {
		manifest := loadManifest(t)
		for _, target := range manifest.Targets {
			if target.ID != "go-echo-fixed" {
				continue
			}
			res := analyzeTarget(t, target)
			got, err := checks.RunPropose(t.Context(), chk, res.Model)
			if err != nil {
				t.Fatalf("RunPropose(go-echo-fixed): %v", err)
			}
			if len(got) != 0 {
				t.Errorf("go-echo-fixed produced %d candidates, want 0: %+v", len(got), got)
			}
		}
	})
}

func TestProposeDeterministic(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{
				ID:           "GET /products/search",
				Method:       model.MethodGet,
				PathTemplate: "/products/search",
				Params: []model.Param{
					{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true},
					{Name: "sort", In: model.ParamInQuery, Type: model.TypeString},
				},
			},
		},
		DataFlows: []model.DataFlow{
			{
				ID:         "df-b",
				Class:      model.ClassInjection,
				RuleID:     "rule-b",
				EndpointID: "GET /products/search",
				Sink:       model.SourceLocation{File: "b.go", Line: 20},
				Source:     model.DataFlowSource{Kind: model.SourceKindUnknown},
			},
			{
				ID:         "df-a",
				Class:      model.ClassInjection,
				RuleID:     "rule-a",
				EndpointID: "GET /products/search",
				Sink:       model.SourceLocation{File: "a.go", Line: 10},
				Source:     model.DataFlowSource{Kind: model.SourceKindQuery, Name: "category"},
			},
		},
	}

	first, err := checks.RunPropose(t.Context(), chk, m)
	if err != nil {
		t.Fatalf("first RunPropose: %v", err)
	}
	second, err := checks.RunPropose(t.Context(), chk, m)
	if err != nil {
		t.Fatalf("second RunPropose: %v", err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("Propose is non-deterministic:\nfirst:  %+v\nsecond: %+v", first, second)
	}
}
