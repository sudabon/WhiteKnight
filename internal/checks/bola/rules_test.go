package bola_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
)

const fixturesRoot = "testdata/rules"

// ruleFixture is one fixture directory and the expected bola findings in it.
type ruleFixture struct {
	dir       string
	endpoints []string
	// sinks maps the expected sink "file:line" to the path parameter name of
	// its source. It is empty for negative fixtures.
	sinks map[string]string
}

// ruleFixtures covers the spec requirement "静的ルールの検出範囲":
//   - 所有者チェックの無い取得を検出する: go-databasesql/positive echo.go:30
//   - 取得後のコード比較があれば報告しない: go-databasesql/negative echo.go (getOrder)
//   - クエリ条件の所有者条件があれば報告しない: go-gorm/negative main.go (getOrder)
//   - ORM のフィルタ条件があれば報告しない: js-sequelize/negative server.js (/orders/:id)
//   - JOIN 条件は所有者チェックとみなさない: js-pg/positive server.ts:9
//   - 応答組み立てに使う所有者キーはチェックとみなさない: js-pg/positive notes.js:9
//   - クエリパラメータは入力元にしない: js-pg/negative server.ts (searchProducts)
//
// The other entries cover each library's positive and negative forms, the
// Depends/Query exclusion of FastAPI sources, and comparisons with literals.
var ruleFixtures = []ruleFixture{
	{
		dir:       "go-databasesql/positive",
		endpoints: []string{"/orders/{id}", "/carts/{id}", "/invoices/{id}"},
		sinks:     map[string]string{"echo.go:30": "id", "echo.go:42": "id", "nethttp.go:19": "id"},
	},
	{dir: "go-databasesql/negative", endpoints: []string{"/orders/{id}", "/products/search", "/invoices/{id}"}},
	{
		dir:       "go-gorm/positive",
		endpoints: []string{"/orders/{id}", "/shipments/{id}"},
		sinks:     map[string]string{"main.go:28": "id", "main.go:37": "id"},
	},
	{dir: "go-gorm/negative", endpoints: []string{"/orders/{id}", "/shipments/{id}", "/returns/{id}"}},
	{
		dir:       "js-pg/positive",
		endpoints: []string{"/orders/{id}", "/notes/{id}"},
		sinks:     map[string]string{"server.ts:9": "id", "notes.js:9": "id"},
	},
	{dir: "js-pg/negative", endpoints: []string{"/products/search", "/orders/{id}", "/notes/{id}"}},
	{
		dir:       "js-mysql2/positive",
		endpoints: []string{"/orders/{id}"},
		sinks:     map[string]string{"server.js:9": "id"},
	},
	{dir: "js-mysql2/negative", endpoints: []string{"/orders/{id}", "/accounts/{id}"}},
	{
		dir:       "js-sequelize/positive",
		endpoints: []string{"/orders/{id}", "/invoices/{id}"},
		sinks:     map[string]string{"server.js:8": "id", "server.js:13": "id"},
	},
	{dir: "js-sequelize/negative", endpoints: []string{"/orders/{id}", "/invoices/{id}"}},
	{
		dir:       "python-dbapi/positive",
		endpoints: []string{"/orders/{id}", "/carts/{cart_id}", "/invoices/{invoice_id}"},
		sinks:     map[string]string{"app.py:20": "id", "app.py:30": "cart_id", "flask_app.py:13": "invoice_id"},
	},
	{dir: "python-dbapi/negative", endpoints: []string{"/orders/{id}", "/shops/{shop}/profile", "/invoices/{id}"}},
	{
		dir:       "python-sqlalchemy/positive",
		endpoints: []string{"/orders/{id}", "/invoices/{id}", "/shipments/{id}"},
		sinks:     map[string]string{"app.py:16": "id", "app.py:26": "id", "app.py:33": "id", "app.py:34": "id"},
	},
	{dir: "python-sqlalchemy/negative", endpoints: []string{"/orders/{id}", "/invoices/{id}", "/shipments/{id}", "/orders/{id}/items"}},
}

func TestFixturesSyntax(t *testing.T) {
	var goFiles, pyFiles []string
	jsDirs := map[string]bool{}
	err := filepath.WalkDir(fixturesRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch {
		case strings.HasSuffix(p, ".go"):
			goFiles = append(goFiles, p)
		case strings.HasSuffix(p, ".py"):
			pyFiles = append(pyFiles, p)
		case isJSFile(p):
			jsDirs[filepath.Dir(p)] = true
		default:
			t.Errorf("unexpected fixture file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(goFiles) == 0 || len(pyFiles) == 0 || len(jsDirs) == 0 {
		t.Fatalf("fixtures missing: go=%d python=%d js dirs=%d", len(goFiles), len(pyFiles), len(jsDirs))
	}

	for _, f := range goFiles {
		if _, parseErr := parser.ParseFile(token.NewFileSet(), f, nil, parser.AllErrors); parseErr != nil {
			t.Errorf("go/parser %s: %v", f, parseErr)
		}
	}

	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to check the Python fixtures: %v", err)
	}
	// py_compile with the bytecode written to a temporary directory, so that
	// no __pycache__ is left in testdata.
	const compile = "import os, py_compile, sys\n" +
		"for i, f in enumerate(sys.argv[2:]):\n" +
		"    py_compile.compile(f, cfile=os.path.join(sys.argv[1], str(i) + '.pyc'), doraise=True)\n"
	args := append([]string{"-I", "-c", compile, t.TempDir()}, pyFiles...)
	if out, runErr := exec.CommandContext(t.Context(), python, args...).CombinedOutput(); runErr != nil { // #nosec G204 -- Fixed script over fixture paths.
		t.Errorf("py_compile: %v\n%s", runErr, out)
	}

	for dir := range jsDirs {
		if errs := analysisErrors(analyze(t, dir, nil)); len(errs) > 0 {
			t.Errorf("analysis errors in %s: %+v", dir, errs)
		}
	}
}

func TestRulesValidate(t *testing.T) {
	rules := bola.New().StaticRules()
	if got := ruleFileNames(rules); !slices.Equal(got, []string{"bola-go.yaml", "bola-js.yaml", "bola-python.yaml"}) {
		t.Fatalf("rule files = %v", got)
	}

	// The startup rule validation of #8 (class tags, unique IDs, key allowlist,
	// languages and modes).
	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{{Class: model.ClassBOLA, Files: rules}})
	if err != nil {
		t.Fatalf("CompileBuiltinAndProviders: %v", err)
	}
	wantIDs := []string{
		"wk-bola-go-database-sql", "wk-bola-go-gorm",
		"wk-bola-js-mysql2", "wk-bola-js-pg", "wk-bola-js-sequelize",
		"wk-bola-python-dbapi", "wk-bola-python-sqlalchemy",
	}
	if !slices.Equal(compiled.CheckIDs, wantIDs) {
		t.Errorf("rule IDs = %v, want %v", compiled.CheckIDs, wantIDs)
	}

	for _, rf := range rules {
		for _, r := range parseRules(t, rf) {
			if r.Mode != "taint" {
				t.Errorf("%s %s: mode = %q, want taint", rf.Name, r.ID, r.Mode)
			}
			if r.Metadata.WhiteKnight.Class != string(model.ClassBOLA) || r.Metadata.WhiteKnight.SinkKind != "db_fetch" {
				t.Errorf("%s %s: metadata = %+v, want class bola and sink_kind db_fetch", rf.Name, r.ID, r.Metadata.WhiteKnight)
			}
		}
	}

	// Semgrep's own offline strict validation.
	if err := statictest.ValidateWithSemgrep(t, rules); err != nil {
		t.Fatalf("ValidateWithSemgrep: %v", err)
	}
}

func TestRuleFixtures(t *testing.T) {
	for _, fx := range ruleFixtures {
		t.Run(fx.dir, func(t *testing.T) {
			res := analyze(t, filepath.Join(fixturesRoot, fx.dir), modelWithEndpoints(fx.endpoints...))
			if errs := analysisErrors(res); len(errs) > 0 {
				t.Errorf("analysis errors: %+v", errs)
			}
			flows := bolaFlows(res)
			want := make([]string, 0, len(fx.sinks))
			for sink := range fx.sinks {
				want = append(want, sink)
			}
			slices.Sort(want)
			if got := sinkSet(flows); !slices.Equal(got, want) {
				t.Fatalf("bola sinks = %v, want %v (flows %+v)", got, want, flows)
			}
			for _, df := range flows {
				sink := df.Sink.File + ":" + strconv.Itoa(df.Sink.Line)
				if df.Source.Kind != model.SourceKindPath || df.Source.Name != fx.sinks[sink] {
					t.Errorf("%s: source = %+v, want path %q", sink, df.Source, fx.sinks[sink])
				}
				if df.SinkKind != "db_fetch" {
					t.Errorf("%s: sink kind = %q, want db_fetch", sink, df.SinkKind)
				}
			}
		})
	}
}

// ownerVocabulary is the owner/tenant field vocabulary of the spec, shared with
// the normalizer's owner and tenant field inference.
var ownerVocabulary = []string{
	"owner", "ownerid", "userid", "createdby", "authorid", "accountid", "customerid", "memberid", "uid",
	"tenant", "tenantid", "orgid", "organizationid", "organisationid", "workspaceid", "teamid", "companyid",
}

// TestOwnerRegex checks that every rule file matches owner/tenant names with
// the same single regex, built from the vocabulary with "_" and "-" allowed
// anywhere, and pins the regex's behavior on names and SQL strings.
func TestOwnerRegex(t *testing.T) {
	alternatives := make([]string, len(ownerVocabulary))
	for i, word := range ownerVocabulary {
		alternatives[i] = strings.Join(strings.Split(word, ""), "[_-]*")
	}
	want := "(?i)^(?:[\"'`][\\s\\S]*?\\b)?[_-]*(?:" + strings.Join(alternatives, "|") +
		")[_-]*(?:$|\\s*=\\s*(?:\\$\\d+|\\?|:\\w+|%s|%\\(\\w+\\)s))"

	for _, rf := range bola.New().StaticRules() {
		regexes := ownerRegexes(t, rf)
		if len(regexes) != 1 || regexes[0] != want {
			t.Errorf("%s: owner regexes = %q, want exactly one equal to the vocabulary regex", rf.Name, regexes)
		}
	}

	re := regexp.MustCompile(want)
	for _, name := range []string{
		"owner", "Owner", "owner_id", "OwnerID", "userId", "user_id", "USER-ID", "u_ser_id", "_owner_id_",
		"created_by", "authorId", "account_id", "customerId", "member_id", "uid", "tenant", "TenantID",
		"org_id", "organization_id", "organisationId", "workspace_id", "teamId", "company_id",
		`"SELECT * FROM orders WHERE id = $1 AND user_id = $2"`,
		`'SELECT id FROM orders WHERE id = ? AND tenant_id = ?'`,
		`"SELECT o.id FROM orders o WHERE o.id = :id AND o.user_id = :uid"`,
		`"... WHERE id = %s AND owner_id = %s"`,
		`"... WHERE tenant_id = %(tenant)s"`,
	} {
		if !re.MatchString(name) {
			t.Errorf("owner regex does not match %q", name)
		}
	}
	for _, other := range []string{
		"id", "user", "username", "owners", "o.user_id", `"user_id"`, "userid2",
		`"SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id WHERE o.id = $1"`,
		"`SELECT * FROM orders WHERE tenant_id = ${x}`",
	} {
		if re.MatchString(other) {
			t.Errorf("owner regex matches %q", other)
		}
	}
}

type ruleDoc struct {
	ID       string `yaml:"id"`
	Mode     string `yaml:"mode"`
	Metadata struct {
		WhiteKnight struct {
			Class    string `yaml:"class"`
			SinkKind string `yaml:"sink_kind"`
		} `yaml:"whiteknight"`
	} `yaml:"metadata"`
}

func parseRules(t *testing.T, rf static.RuleFile) []ruleDoc {
	t.Helper()
	var doc struct {
		Rules []ruleDoc `yaml:"rules"`
	}
	if err := yaml.Unmarshal(rf.Content, &doc); err != nil {
		t.Fatalf("parse %s: %v", rf.Name, err)
	}
	if len(doc.Rules) == 0 {
		t.Fatalf("%s has no rules", rf.Name)
	}
	return doc.Rules
}

// ownerRegexes returns the distinct regexes of metavariable-regex operators on
// $OWN in a rule file.
func ownerRegexes(t *testing.T, rf static.RuleFile) []string {
	t.Helper()
	var root any
	if err := yaml.Unmarshal(rf.Content, &root); err != nil {
		t.Fatalf("parse %s: %v", rf.Name, err)
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if mr, ok := x["metavariable-regex"].(map[string]any); ok && mr["metavariable"] == "$OWN" {
				if re, ok := mr["regex"].(string); ok && !slices.Contains(out, re) {
					out = append(out, re)
				}
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(root)
	return out
}

func ruleFileNames(files []static.RuleFile) []string {
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.Name
	}
	return names
}
