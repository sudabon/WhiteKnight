package conformance

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadManifest(t *testing.T) *Manifest {
	t.Helper()
	m, err := LoadManifest(DefaultManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestManifestLoad(t *testing.T) {
	m := loadManifest(t)
	if m.Network.Name != "wk-targets" || m.Network.Subnet != "172.29.70.0/24" {
		t.Errorf("network = %+v", m.Network)
	}
	want := map[string][]int64{"userA": {1001, 1002}, "userB": {2001, 2002}, "admin": {3001}}
	if len(m.Users) != len(want) {
		t.Fatalf("users = %+v", m.Users)
	}
	for name, orders := range want {
		u, ok := m.User(name)
		if !ok || !slices.Equal(u.Orders, orders) || u.Token != "wk-target-token-"+name {
			t.Errorf("user %s = %+v", name, u)
		}
		for _, id := range orders {
			if owner, ok := m.Owner(id); !ok || owner.Name != name {
				t.Errorf("owner of %d = %+v", id, owner)
			}
		}
	}
	if u, _ := m.User("admin"); u.Role != "admin" {
		t.Errorf("admin role = %q", u.Role)
	}
}

// readLine returns line n (1-based) of a file below the target directory.
func readLine(t *testing.T, m *Manifest, target Target, file string, n int) (string, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(m.Root, target.Dir, file)) // #nosec G304 -- Paths from the manifest under testdata/targets.
	if err != nil {
		t.Errorf("%s: %s: %v", target.ID, file, err)
		return "", false
	}
	lines := strings.Split(string(data), "\n")
	if n < 1 || n > len(lines) {
		t.Errorf("%s: %s:%d: the file has %d lines", target.ID, file, n, len(lines))
		return "", false
	}
	return lines[n-1], true
}

func TestManifestTargets(t *testing.T) {
	m := loadManifest(t)
	if len(m.Targets) != 10 {
		t.Fatalf("%d targets, want 10", len(m.Targets))
	}
	runnableLangs := map[string]bool{"go-echo": true, "node-express": true, "python-fastapi": true}
	ports := map[int]string{}
	for _, lang := range []string{"go-echo", "node-express", "python-fastapi", "go-nethttp", "python-flask"} {
		for _, variant := range []string{"vulnerable", "fixed"} {
			id := lang + "-" + variant
			tg, ok := m.Target(id)
			if !ok {
				t.Errorf("target %s is missing", id)
				continue
			}
			label := map[string]string{"vulnerable": "a", "fixed": "b"}[variant]
			if tg.Lang != lang || tg.Variant != variant || tg.Dir != lang+"/"+variant || tg.OpenAPI != tg.Dir+"/openapi.yaml" ||
				tg.Host != "wk-target-"+lang+"-"+label || tg.Port != 8080 || tg.Runnable != runnableLangs[lang] {
				t.Errorf("%s = %+v", id, tg)
			}
			files := []string{"openapi.yaml"}
			if tg.Runnable {
				files = append(files, "Dockerfile")
				if tg.Service != "wk-target-"+id || tg.LoopbackPort == 0 {
					t.Errorf("%s: service %q, loopback port %d", id, tg.Service, tg.LoopbackPort)
				}
				if other, dup := ports[tg.LoopbackPort]; dup {
					t.Errorf("%s and %s share loopback port %d", id, other, tg.LoopbackPort)
				}
				ports[tg.LoopbackPort] = id
			} else if tg.LoopbackPort != 0 || tg.Service != "" {
				t.Errorf("%s: a static fixture has a service or loopback port", id)
			}
			for _, e := range tg.Endpoints {
				files = append(files, e.Handler.File)
			}
			for _, f := range files {
				if _, err := os.Stat(filepath.Join(m.Root, tg.Dir, f)); err != nil {
					t.Errorf("%s: %v", id, err)
				}
			}
			if !slices.Equal(tg.UndocumentedRoutes, []Route{{Method: "GET", Path: "/healthz"}}) {
				t.Errorf("%s undocumented routes = %+v", id, tg.UndocumentedRoutes)
			}
		}
	}
}

func TestManifestAnchors(t *testing.T) {
	m := loadManifest(t)
	checked := 0
	for _, tg := range m.Targets {
		var locs []Location
		for _, e := range tg.Endpoints {
			locs = append(locs, e.Handler)
		}
		for _, f := range tg.Expected {
			if f.Sink != nil {
				locs = append(locs, *f.Sink)
			}
		}
		for _, loc := range locs {
			if loc.Anchor == "" {
				t.Errorf("%s: %s:%d has no anchor", tg.ID, loc.File, loc.Line)
				continue
			}
			line, ok := readLine(t, m, tg, loc.File, loc.Line)
			if !ok {
				continue
			}
			checked++
			if !strings.Contains(line, loc.Anchor) {
				t.Errorf("%s: %s:%d does not contain %q: %q", tg.ID, loc.File, loc.Line, loc.Anchor, strings.TrimSpace(line))
			}
		}
	}
	if checked == 0 {
		t.Fatal("no locations were checked")
	}
}

func TestManifestExpectedVerdicts(t *testing.T) {
	m := loadManifest(t)
	want := map[string]Finding{
		ClassBOLA: {Class: ClassBOLA, Method: "GET", Path: "/orders/{id}", Param: "id"},
		ClassSQLi: {Class: ClassSQLi, Method: "GET", Path: "/products/search", Param: "category"},
	}
	for _, tg := range m.Targets {
		verdict := map[string]string{"vulnerable": VerdictVulnerable, "fixed": VerdictNotVulnerable}[tg.Variant]
		counts := map[string]int{}
		for _, f := range tg.Expected {
			counts[f.Class]++
			w, known := want[f.Class]
			if !known {
				t.Errorf("%s: unexpected class %q", tg.ID, f.Class)
				continue
			}
			if f.Method != w.Method || f.Path != w.Path || f.Param != w.Param || f.Verdict != verdict {
				t.Errorf("%s: finding %+v, want %s %s %s verdict %s", tg.ID, f, w.Method, w.Path, w.Param, verdict)
			}
			if (f.Sink != nil) != (verdict == VerdictVulnerable) {
				t.Errorf("%s: %s sink = %+v; vulnerable findings need a sink, others none", tg.ID, f.Class, f.Sink)
			}
		}
		for class := range want {
			if counts[class] != 1 {
				t.Errorf("%s: %d %s findings, want 1", tg.ID, counts[class], class)
			}
		}
		wantOwner := map[string]bool{"none": tg.Variant == "vulnerable", "code": tg.Variant == "fixed", "query": tg.Variant == "fixed"}
		if !wantOwner[tg.OwnerCheck] {
			t.Errorf("%s: owner_check %q does not fit variant %s", tg.ID, tg.OwnerCheck, tg.Variant)
		}
	}
}
