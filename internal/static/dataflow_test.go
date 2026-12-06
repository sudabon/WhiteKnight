package static_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

func TestClassifySource(t *testing.T) {
	pathParams := map[string]bool{"id": true, "order_id": true}
	cases := []struct {
		fw       string
		expr     string
		wantKind string
		wantName string
	}{
		// echo
		{"echo", `c.Param("id")`, model.SourceKindPath, "id"},
		{"echo", `c.QueryParam("q")`, model.SourceKindQuery, "q"},
		{"echo", `c.FormValue("name")`, model.SourceKindBody, "name"},
		{"echo", `c.Bind(&payload)`, model.SourceKindBody, ""},
		{"echo", `c.Request().Header.Get("X-Token")`, model.SourceKindHeader, "X-Token"},
		{"echo", `c.Cookie("sid")`, model.SourceKindCookie, "sid"},
		// net/http
		{"net/http", `r.PathValue("id")`, model.SourceKindPath, "id"},
		{"net/http", `r.URL.Query().Get("category")`, model.SourceKindQuery, "category"},
		{"net/http", `r.Header.Get("Authorization")`, model.SourceKindHeader, "Authorization"},
		{"net/http", `r.Cookie("session")`, model.SourceKindCookie, "session"},
		{"net/http", `r.Body`, model.SourceKindBody, ""},
		{"net/http", `r.FormValue("x")`, model.SourceKindUnknown, ""},
		// Express
		{"express", `req.params.id`, model.SourceKindPath, "id"},
		{"express", `req.params["id"]`, model.SourceKindPath, "id"},
		{"express", `req.query.q`, model.SourceKindQuery, "q"},
		{"express", `req.body.email`, model.SourceKindBody, "email"},
		{"express", `req.body`, model.SourceKindBody, ""},
		{"express", `req.headers["x-api-key"]`, model.SourceKindHeader, "x-api-key"},
		{"express", `req.get('authorization')`, model.SourceKindHeader, "authorization"},
		{"express", `req.cookies.sid`, model.SourceKindCookie, "sid"},
		// FastAPI
		{"fastapi", `id`, model.SourceKindPath, "id"},
		{"fastapi", `q: str = Query(...)`, model.SourceKindQuery, "q"},
		{"fastapi", `x: str = Header(None)`, model.SourceKindHeader, "x"},
		{"fastapi", `s: str = Cookie(None)`, model.SourceKindCookie, "s"},
		{"fastapi", `payload: Item = Body(...)`, model.SourceKindBody, "payload"},
		{"fastapi", `category: str = None`, model.SourceKindUnknown, ""},
		// Flask
		{"flask", `order_id`, model.SourceKindPath, "order_id"},
		{"flask", `request.args.get("category")`, model.SourceKindQuery, "category"},
		{"flask", `request.form["item"]`, model.SourceKindBody, "item"},
		{"flask", `request.json["item"]`, model.SourceKindBody, "item"},
		{"flask", `request.get_json()`, model.SourceKindBody, ""},
		{"flask", `request.headers.get("Authorization")`, model.SourceKindHeader, "Authorization"},
		{"flask", `request.cookies.get("sid")`, model.SourceKindCookie, "sid"},
		// Unrecognized
		{"echo", `os.Getenv("FOO")`, model.SourceKindUnknown, ""},
		{"express", `someHelper()`, model.SourceKindUnknown, ""},
	}
	for _, tc := range cases {
		kind, name := static.ClassifySource(tc.fw, tc.expr, pathParams)
		if kind != tc.wantKind || name != tc.wantName {
			t.Errorf("ClassifySource(%q, %q) = (%q, %q), want (%q, %q)", tc.fw, tc.expr, kind, name, tc.wantKind, tc.wantName)
		}
	}
}

func TestBuildDataFlows(t *testing.T) {
	dir := t.TempDir()
	goContent := "package main\nfunc getOrder(c Context) {\n\tid := c.Param(\"id\")\n\tdb.Query(\"SELECT \" + id)\n}\nfunc helper() {\n\tdb.Query(\"SELECT \" + x)\n}\n"
	jsContent := "function search(req) {\n  const q = req.query.q;\n  pool.query(q);\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(jsContent), 0o600); err != nil {
		t.Fatal(err)
	}

	paramStart := strings.Index(goContent, `c.Param("id")`)
	paramEnd := paramStart + len(`c.Param("id")`)
	queryStart := strings.Index(jsContent, `req.query.q`)
	queryEnd := queryStart + len(`req.query.q`)

	out := &semgrep.Output{
		Results: []semgrep.Result{
			// 1. Echo path param -> SQLi (mapped to GET /orders/{orderId} with id->orderId).
			{
				CheckID: "sqli-go",
				Path:    filepath.Join(dir, "main.go"),
				Start:   semgrep.Position{Line: 4, Col: 2},
				End:     semgrep.Position{Line: 4, Col: 25},
				Extra: semgrep.ResultExtra{
					Metadata: map[string]any{
						"whiteknight": map[string]any{"class": "injection_sqli", "rule_id": "sqli-go"},
					},
					DataflowTrace: &semgrep.DataflowTrace{
						TaintSource: &semgrep.TaintLocation{
							Kind: "CliLoc",
							Location: semgrep.Location{
								Path:  filepath.Join(dir, "main.go"),
								Start: semgrep.Position{Line: 3, Offset: paramStart},
								End:   semgrep.Position{Line: 3, Offset: paramEnd},
							},
						},
					},
				},
			},
			// 2. Express query param -> SQLi (search rule with $SOURCE).
			{
				CheckID: "sqli-js",
				Path:    filepath.Join(dir, "app.js"),
				Start:   semgrep.Position{Line: 3, Col: 3},
				End:     semgrep.Position{Line: 3, Col: 16},
				Extra: semgrep.ResultExtra{
					Metadata: map[string]any{
						"whiteknight": map[string]any{"class": "injection_sqli", "rule_id": "sqli-js"},
					},
					Metavars: map[string]semgrep.Metavar{
						"$SOURCE": {
							Start: semgrep.Position{Line: 2, Offset: queryStart},
							End:   semgrep.Position{Line: 2, Offset: queryEnd},
						},
					},
				},
			},
			// 3. Helper function outside any handler -> empty EndpointID + dataflow_unattributed.
			{
				CheckID: "sqli-helper",
				Path:    filepath.Join(dir, "main.go"),
				Start:   semgrep.Position{Line: 7, Col: 2},
				End:     semgrep.Position{Line: 7, Col: 24},
				Extra: semgrep.ResultExtra{
					Metadata: map[string]any{
						"whiteknight": map[string]any{"class": "injection_sqli", "rule_id": "sqli-helper"},
					},
				},
			},
			// 4. Pattern rule inside handler with no source -> kind=unknown, name="".
			{
				CheckID: "bola-sink-only",
				Path:    filepath.Join(dir, "main.go"),
				Start:   semgrep.Position{Line: 4, Col: 2},
				End:     semgrep.Position{Line: 4, Col: 25},
				Extra: semgrep.ResultExtra{
					Metadata: map[string]any{
						"whiteknight": map[string]any{"class": "bola", "rule_id": "bola-sink-only"},
					},
				},
			},
		},
	}

	routes := []static.Route{
		// Handler shared by 2 endpoints to also verify duplication per endpoint.
		{
			Framework:      "echo",
			Method:         "GET",
			RawPath:        "/orders/:id",
			HandlerFile:    "main.go",
			HandlerLine:    2,
			HandlerEndLine: 5,
			EndpointID:     "GET /orders/{orderId}",
			ParamMap:       map[string]string{"id": "orderId"},
		},
		{
			Framework:      "express",
			Method:         "GET",
			RawPath:        "/search",
			HandlerFile:    "app.js",
			HandlerLine:    1,
			HandlerEndLine: 4,
			EndpointID:     "GET /search",
		},
	}

	flows, warnings := static.BuildDataFlows(dir, out, routes)
	if len(flows) != 4 {
		t.Fatalf("flows = %+v, want 4", flows)
	}

	byRule := map[string]model.DataFlow{}
	for _, f := range flows {
		if len(f.ID) != 16 {
			t.Errorf("DataFlow ID %q should be 16 hex chars", f.ID)
		}
		byRule[f.RuleID] = f
	}

	// Check 1: echo path param translated id -> orderId.
	f1 := byRule["sqli-go"]
	if f1.EndpointID != "GET /orders/{orderId}" || f1.Source.Kind != model.SourceKindPath || f1.Source.Name != "orderId" {
		t.Errorf("sqli-go flow = %+v, want endpoint GET /orders/{orderId} path/orderId", f1)
	}
	// Check 2: express query param.
	f2 := byRule["sqli-js"]
	if f2.EndpointID != "GET /search" || f2.Source.Kind != model.SourceKindQuery || f2.Source.Name != "q" {
		t.Errorf("sqli-js flow = %+v, want endpoint GET /search query/q", f2)
	}
	// Check 3: unattributed helper.
	f3 := byRule["sqli-helper"]
	if f3.EndpointID != "" {
		t.Errorf("sqli-helper EndpointID = %q, want empty", f3.EndpointID)
	}
	if len(warnings) != 1 || warnings[0].Code != static.WarnDataFlowUnattributed {
		t.Errorf("warnings = %+v, want 1 dataflow_unattributed", warnings)
	}
	// Check 4: unknown source.
	f4 := byRule["bola-sink-only"]
	if f4.EndpointID != "GET /orders/{orderId}" || f4.Source.Kind != model.SourceKindUnknown || f4.Source.Name != "" {
		t.Errorf("bola-sink-only flow = %+v, want unknown/empty source", f4)
	}
}

func TestAnalyzeDataFlows(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	dir := t.TempDir()
	goSrc := `package main
import "database/sql"
type Ctx interface { Param(string) string }
type Echo interface { GET(string, func(Ctx) error) }
var db *sql.DB
func setup(e Echo) {
	e.GET("/orders/:id", getOrder)
}
func getOrder(c Ctx) error {
	id := c.Param("id")
	_, _ = db.Query("SELECT * FROM orders WHERE id = " + id)
	return nil
}
`
	jsSrc := `import express from 'express';
const app = express();
app.get('/search', searchItems);
function searchItems(req: any, res: any) {
  const q = req.query.q;
  pool.query("SELECT * FROM items WHERE name = '" + q + "'");
  res.json([]);
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.ts"), []byte(jsSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	sqliRule := static.RuleFile{
		Name: "test_sqli.yaml",
		Content: []byte(`rules:
  - id: test-sqli-go
    mode: taint
    languages: [go]
    severity: ERROR
    message: go sqli
    metadata:
      whiteknight:
        class: injection_sqli
    pattern-sources:
      - pattern: $C.Param(...)
    pattern-sinks:
      - pattern: $DB.Query($Q)
  - id: test-sqli-ts
    mode: taint
    languages: [typescript]
    severity: ERROR
    message: ts sqli
    metadata:
      whiteknight:
        class: injection_sqli
    pattern-sources:
      - pattern: $REQ.query.$P
    pattern-sinks:
      - pattern: $POOL.query($Q)
`),
	}

	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassInjection, Files: []static.RuleFile{sqliRule}},
	})
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	baseModel := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "GET /orders/{orderId}", Method: "GET", PathTemplate: "/orders/{orderId}"},
			{ID: "GET /search", Method: "GET", PathTemplate: "/search"},
		},
	}

	res, err := analyzer.Analyze(t.Context(), uuid.New(), dir, baseModel)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	var foundGo, foundTS bool
	for _, df := range res.Model.DataFlows {
		if df.EndpointID == "GET /orders/{orderId}" && df.Source.Kind == model.SourceKindPath && df.Source.Name == "orderId" {
			foundGo = true
		}
		if df.EndpointID == "GET /search" && df.Source.Kind == model.SourceKindQuery && df.Source.Name == "q" {
			foundTS = true
		}
	}
	if !foundGo || !foundTS {
		t.Fatalf("expected both echo path->orderId and express query->q DataFlows, got %+v (routes=%+v)", res.Model.DataFlows, res.Routes)
	}
}
