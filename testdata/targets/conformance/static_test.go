package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// openAPIVersions is the OpenAPI version of each language.
var openAPIVersions = map[string]string{
	"go-echo": "3.0.3", "node-express": "3.0.3", "go-nethttp": "3.0.3",
	"python-fastapi": "3.1.0", "python-flask": "3.1.0",
}

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- Paths under testdata/targets.
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func openAPIDocs(t *testing.T, m *Manifest) map[string]map[string]any {
	t.Helper()
	docs := map[string]map[string]any{}
	for _, tg := range m.Targets {
		docs[tg.ID] = readYAML(t, filepath.Join(m.Root, tg.OpenAPI))
	}
	return docs
}

// dig follows keys through nested maps.
func dig(v any, keys ...string) (any, bool) {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

func TestOpenAPIContractsIdentical(t *testing.T) {
	m := loadManifest(t)
	docs := openAPIDocs(t, m)
	var reference []byte
	var referenceID string
	for _, tg := range m.Targets {
		doc := docs[tg.ID]
		if got := fmt.Sprint(doc["openapi"]); got != openAPIVersions[tg.Lang] {
			t.Errorf("%s: openapi %s, want %s", tg.ID, got, openAPIVersions[tg.Lang])
		}
		wantServers := []any{map[string]any{"url": "http://" + tg.Host + ":8080"}}
		if !reflect.DeepEqual(doc["servers"], wantServers) {
			t.Errorf("%s: servers %v, want %v", tg.ID, doc["servers"], wantServers)
		}
		rest := map[string]any{}
		for k, v := range doc {
			if k != "openapi" && k != "servers" {
				rest[k] = v
			}
		}
		canonical, err := json.Marshal(rest)
		if err != nil {
			t.Fatal(err)
		}
		if reference == nil {
			reference, referenceID = canonical, tg.ID
			continue
		}
		if !bytes.Equal(canonical, reference) {
			t.Errorf("%s: the contract differs from %s", tg.ID, referenceID)
		}
	}
}

func TestOpenAPISecurity(t *testing.T) {
	m := loadManifest(t)
	for id, doc := range openAPIDocs(t, m) {
		if !reflect.DeepEqual(doc["security"], []any{map[string]any{"bearerAuth": []any{}}}) {
			t.Errorf("%s: root security = %v, want bearerAuth", id, doc["security"])
		}
		if scheme, _ := dig(doc, "components", "securitySchemes", "bearerAuth"); !reflect.DeepEqual(scheme, map[string]any{"type": "http", "scheme": "bearer"}) {
			t.Errorf("%s: bearerAuth = %v", id, scheme)
		}
		if sec, ok := dig(doc, "paths", "/products/search", "get", "security"); !ok || !reflect.DeepEqual(sec, []any{}) {
			t.Errorf("%s: /products/search security = %v, want []", id, sec)
		}
		if _, ok := dig(doc, "paths", "/orders/{id}", "get"); !ok {
			t.Errorf("%s: GET /orders/{id} is missing", id)
		}
		if sec, ok := dig(doc, "paths", "/orders/{id}", "get", "security"); ok {
			t.Errorf("%s: /orders/{id} overrides security with %v; it must inherit the root", id, sec)
		}
		if _, ok := dig(doc, "paths", "/healthz"); ok {
			t.Errorf("%s: /healthz must not be documented", id)
		}
		if p, _ := dig(doc, "paths", "/orders/{id}", "get", "parameters"); !hasExample(p, "id", 1001) {
			t.Errorf("%s: the id parameter lacks example 1001", id)
		}
		if p, _ := dig(doc, "paths", "/products/search", "get", "parameters"); !hasExample(p, "category", "books") {
			t.Errorf("%s: the category parameter lacks example books", id)
		}
		if owner, ok := dig(doc, "components", "schemas", "Order", "properties", "owner"); !ok || owner == nil {
			t.Errorf("%s: Order has no owner property", id)
		}
	}
}

func hasExample(params any, name string, want any) bool {
	list, _ := params.([]any)
	for _, p := range list {
		if pm, ok := p.(map[string]any); ok && pm["name"] == name {
			return reflect.DeepEqual(pm["example"], want)
		}
	}
	return false
}

func TestOpenAPINoExternalRefs(t *testing.T) {
	m := loadManifest(t)
	refs := 0
	for id, doc := range openAPIDocs(t, m) {
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case map[string]any:
				for k, child := range v {
					if k == "$ref" {
						refs++
						if s, _ := child.(string); !strings.HasPrefix(s, "#/") {
							t.Errorf("%s: $ref %v is not a local reference", id, child)
						}
					}
					walk(child)
				}
			case []any:
				for _, child := range v {
					walk(child)
				}
			}
		}
		walk(doc)
	}
	if refs == 0 {
		t.Error("no $ref was found; the test checks nothing")
	}
}

// composeService is the part of a Compose service the exposure test reads.
type composeService struct {
	Ports    []any          `yaml:"ports"`
	Expose   []any          `yaml:"expose"`
	Networks any            `yaml:"networks"`
	Extra    map[string]any `yaml:",inline"`
}

type composeFile struct {
	Networks map[string]map[string]any `yaml:"networks"`
	Services map[string]composeService `yaml:"services"`
}

func readCompose(path string) (composeFile, error) {
	var c composeFile
	data, err := os.ReadFile(path) // #nosec G304 -- Compose files under testdata/targets.
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// serviceNetworks returns the network names of a service and their aliases.
func serviceNetworks(v any) map[string][]string {
	out := map[string][]string{}
	switch n := v.(type) {
	case []any:
		for _, name := range n {
			out[fmt.Sprint(name)] = nil
		}
	case map[string]any:
		for name, cfg := range n {
			out[name] = nil
			aliases, _ := dig(cfg, "aliases")
			list, _ := aliases.([]any)
			for _, a := range list {
				out[name] = append(out[name], fmt.Sprint(a))
			}
		}
	}
	return out
}

// composeExposureProblems checks that the default definition publishes
// nothing and joins internal networks only, and that the override publishes
// each runnable target on 127.0.0.1 only, at its manifest port.
func composeExposureProblems(m *Manifest, basePath, loopbackPath string) ([]string, error) {
	base, err := readCompose(basePath)
	if err != nil {
		return nil, err
	}
	loopback, err := readCompose(loopbackPath)
	if err != nil {
		return nil, err
	}
	var problems []string
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	for name, net := range base.Networks {
		if net["internal"] != true {
			report("compose.yaml: network %s is not internal", name)
		}
	}
	if net := base.Networks[m.Network.Name]; net == nil || !strings.Contains(fmt.Sprint(net["ipam"]), m.Network.Subnet) {
		report("compose.yaml: network %s lacks subnet %s", m.Network.Name, m.Network.Subnet)
	}
	for name, svc := range base.Services {
		if len(svc.Ports) > 0 {
			report("compose.yaml: service %s publishes ports %v", name, svc.Ports)
		}
		if _, ok := svc.Extra["network_mode"]; ok {
			report("compose.yaml: service %s sets network_mode", name)
		}
		nets := serviceNetworks(svc.Networks)
		if len(nets) == 0 {
			report("compose.yaml: service %s has no explicit network", name)
		}
		for n := range nets {
			if base.Networks[n] == nil {
				report("compose.yaml: service %s joins undeclared network %s", name, n)
			}
		}
	}
	loopbackPort := regexp.MustCompile(`^127\.0\.0\.1:([0-9]+):8080$`)
	published := map[string]string{}
	for name, svc := range loopback.Services {
		for _, p := range svc.Ports {
			s, ok := p.(string)
			if mp, isMap := p.(map[string]any); isMap {
				s, ok = fmt.Sprintf("%v:%v:%v", mp["host_ip"], mp["published"], mp["target"]), mp["host_ip"] == "127.0.0.1"
			}
			if !ok || !strings.HasPrefix(s, "127.0.0.1:") {
				report("compose.loopback.yaml: service %s publishes %v outside 127.0.0.1", name, p)
				continue
			}
			if sub := loopbackPort.FindStringSubmatch(s); sub != nil {
				published[name] = sub[1]
			}
		}
	}
	for _, tg := range m.Runnable() {
		svc, ok := base.Services[tg.Service]
		if !ok {
			report("compose.yaml: service %s of %s is missing", tg.Service, tg.ID)
			continue
		}
		if aliases := serviceNetworks(svc.Networks)[m.Network.Name]; len(aliases) != 1 || aliases[0] != tg.Host {
			report("compose.yaml: %s aliases %v, want [%s]", tg.Service, aliases, tg.Host)
		}
		if got := published[tg.Service]; got != fmt.Sprint(tg.LoopbackPort) {
			report("compose.loopback.yaml: %s publishes %q, want 127.0.0.1:%d:8080", tg.Service, got, tg.LoopbackPort)
		}
	}
	return problems, nil
}

func TestComposeExposure(t *testing.T) {
	m := loadManifest(t)
	problems, err := composeExposureProblems(m, filepath.Join(m.Root, "compose.yaml"), filepath.Join(m.Root, "compose.loopback.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestComposeExposureRejectsPublicPorts(t *testing.T) {
	m := loadManifest(t)
	data, err := os.ReadFile(filepath.Join(m.Root, "compose.loopback.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(data), `"127.0.0.1:18081:8080"`, `"127.0.0.1:18081:8080"
      - "0.0.0.0:18091:8080"`, 1)
	if bad == string(data) {
		t.Fatal("the loopback override has no 127.0.0.1:18081 entry to extend")
	}
	path := filepath.Join(t.TempDir(), "compose.loopback.yaml")
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := composeExposureProblems(m, filepath.Join(m.Root, "compose.yaml"), path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(problems, "\n"), "0.0.0.0:18091:8080") {
		t.Errorf("a 0.0.0.0 port in the override was not reported: %v", problems)
	}
}

// forbiddenWords must not appear in variant directories, which become the
// source zips: they would hand the answer to the analysis.
var forbiddenWords = regexp.MustCompile(`(?i)vulnerab|bola|idor|sqli|injection|insecure|exploit`)

// leakWord returns the first forbidden word in data, case-insensitively. The
// word sqlite (for example go-sqlite3 in a go.sum) contains "sqli" but
// reveals nothing, so it is not counted.
func leakWord(data []byte) string {
	for _, loc := range forbiddenWords.FindAllIndex(data, -1) {
		word := data[loc[0]:loc[1]]
		if bytes.EqualFold(word, []byte("sqli")) && loc[1]+2 <= len(data) && bytes.EqualFold(data[loc[1]:loc[1]+2], []byte("te")) {
			continue
		}
		return string(word)
	}
	return ""
}

// excludedDirs are dependency and build directories, never part of a source zip.
var excludedDirs = map[string]bool{"node_modules": true, ".venv": true, "venv": true, "__pycache__": true, "dist": true, "bin": true, ".git": true}

func TestLeakWord(t *testing.T) {
	for in, want := range map[string]string{
		"github.com/mattn/go-sqlite3": "", "SQLite": "", "plain text": "", "sqli": "sqli",
		"an SQLi demo": "SQLi", "Injection": "Injection", "parabola": "bola", "sqlite then sqli": "sqli",
	} {
		if got := leakWord([]byte(in)); got != want {
			t.Errorf("leakWord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNoAnswerLeakWords(t *testing.T) {
	m := loadManifest(t)
	scanned := 0
	for _, tg := range m.Targets {
		root := filepath.Join(m.Root, tg.Dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if excludedDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			data, err := os.ReadFile(path) // #nosec G304 -- Files under the variant directory.
			if err != nil {
				return err
			}
			scanned++
			rel, _ := filepath.Rel(m.Root, path)
			if w := leakWord(data); w != "" {
				t.Errorf("%s contains %q", rel, w)
			}
			if w := leakWord([]byte(rel[len(tg.Dir):])); w != "" {
				t.Errorf("file name %s contains %q", rel, w)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned == 0 {
		t.Fatal("no files were scanned")
	}
}

func TestStaticFixturesSyntax(t *testing.T) {
	m := loadManifest(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 is required for the Python syntax check")
	}
	checked := 0
	for _, tg := range m.Targets {
		if tg.Runnable {
			continue
		}
		root := filepath.Join(m.Root, tg.Dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			switch filepath.Ext(path) {
			case ".go":
				checked++
				if _, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors); err != nil {
					t.Errorf("%s: %v", path, err)
				}
			case ".py":
				checked++
				// Compile to a temporary file so no __pycache__ lands in the fixture.
				cfile := filepath.Join(t.TempDir(), "out.pyc")
				cmd := exec.CommandContext(t.Context(), python, "-c",
					"import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)", path, cfile)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%s: %v\n%s", path, err, out)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 4 {
		t.Fatalf("only %d sources were checked", checked)
	}
}
