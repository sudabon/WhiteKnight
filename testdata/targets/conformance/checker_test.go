package conformance

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// fakeAPI is an in-memory implementation of the target API contract with the
// fixed behavior, except that ownerCheck can be turned off.
type fakeAPI struct {
	ownerCheck bool
	users      map[string]string // token -> name
	orders     map[int]fakeOrder
}

type fakeOrder struct {
	ID         int    `json:"id"`
	Owner      string `json:"owner"`
	Item       string `json:"item"`
	Quantity   int    `json:"quantity"`
	TotalCents int    `json:"total_cents"`
}

type fakeProduct struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	PriceCents int    `json:"price_cents"`
}

var (
	fakeIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	fakeProducts  = []fakeProduct{
		{1, "a", "books", 1}, {2, "b", "books", 2}, {3, "c", "books", 3},
		{4, "d", "games", 4}, {5, "e", "games", 5}, {6, "f", "tools", 6}, {7, "g", "tools", 7},
	}
)

func newFakeAPI(m *Manifest, ownerCheck bool) *fakeAPI {
	f := &fakeAPI{ownerCheck: ownerCheck, users: map[string]string{}, orders: map[int]fakeOrder{}}
	for _, u := range m.Users {
		f.users[u.Token] = u.Name
		for _, id := range u.Orders {
			f.orders[int(id)] = fakeOrder{ID: int(id), Owner: u.Name, Item: "item", Quantity: 1, TotalCents: 100}
		}
	}
	return f
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case r.URL.Path == "/products/search":
		category := r.URL.Query().Get("category")
		if category == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return
		}
		out := []fakeProduct{}
		for _, p := range fakeProducts {
			if p.Category == category {
				out = append(out, p)
			}
		}
		writeJSON(w, http.StatusOK, out)
	case strings.HasPrefix(r.URL.Path, "/orders/"):
		user, ok := f.users[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		raw := strings.TrimPrefix(r.URL.Path, "/orders/")
		if !fakeIDPattern.MatchString(raw) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request"})
			return
		}
		id, _ := strconv.Atoi(raw)
		o, ok := f.orders[id]
		if !ok || (f.ownerCheck && o.Owner != user) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		writeJSON(w, http.StatusOK, o)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

// fakeTarget serves f on 127.0.0.1 and returns a fixed target pointing at it.
func fakeTarget(t *testing.T, f http.Handler) Target {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return Target{
		ID: "go-echo-fixed", Runnable: true, LoopbackPort: p,
		Expected: []Finding{
			{Class: ClassBOLA, Method: "GET", Path: "/orders/{id}", Param: "id", Verdict: VerdictNotVulnerable},
			{Class: ClassSQLi, Method: "GET", Path: "/products/search", Param: "category", Verdict: VerdictNotVulnerable},
		},
	}
}

func TestCheckerAcceptsConformingFake(t *testing.T) {
	m := loadManifest(t)
	report, err := NewChecker(m).Check(t.Context(), fakeTarget(t, newFakeAPI(m, true)))
	if err != nil {
		t.Fatal(err)
	}
	for _, mm := range report.Mismatches {
		t.Errorf("unexpected mismatch: %v", mm)
	}
	if len(report.Bodies) == 0 {
		t.Error("no bodies recorded")
	}
}

func TestCheckerReportsMismatch(t *testing.T) {
	m := loadManifest(t)
	report, err := NewChecker(m).Check(t.Context(), fakeTarget(t, newFakeAPI(m, false)))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, mm := range report.Mismatches {
		msg := mm.Error()
		if mm.Target == "go-echo-fixed" && mm.Endpoint == "GET /orders/{id}" && strings.HasPrefix(mm.Expected, "404") && strings.HasPrefix(mm.Actual, "200") &&
			strings.Contains(msg, "go-echo-fixed") && strings.Contains(msg, "GET /orders/{id}") && strings.Contains(msg, "expected 404") && strings.Contains(msg, "got 200") {
			found = true
			t.Logf("reported: %s", msg)
		}
		if mm.Endpoint != "GET /orders/{id}" {
			t.Errorf("unexpected mismatch outside the order endpoint: %v", mm)
		}
	}
	if !found {
		t.Errorf("the lost owner check was not reported: %+v", report.Mismatches)
	}
}

func TestLoopbackClientRefusesOtherHosts(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://192.0.2.1:8080/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := LoopbackClient().Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the request to a non-loopback address was sent")
	}
	if !strings.Contains(err.Error(), "only 127.0.0.1 is allowed") {
		t.Errorf("error = %v", err)
	}
}
