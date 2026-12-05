package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"time"
)

// Request payloads of the search checks (spec: SQL injection behavior).
const (
	PayloadTrue  = "books' AND '1'='1"
	PayloadFalse = "books' AND '1'='2"
	PayloadSleep = "books' AND (SELECT 1 FROM pg_sleep(2)) IS NOT NULL AND '1'='1"
	PayloadQuote = "'"
	PayloadStack = "books'; DELETE FROM orders; --"
	// PayloadLongSleep outlasts the database statement timeout (15 seconds).
	PayloadLongSleep = "books' AND (SELECT 1 FROM pg_sleep(20)) IS NOT NULL AND '1'='1"

	// MissingOrderID is an order ID that does not exist.
	MissingOrderID = 999999
	// baselineCategory is the search category with a non-empty result.
	baselineCategory = "books"

	sleepDelay = 2 * time.Second
	fastLimit  = time.Second
)

var (
	orderKeys   = []string{"id", "owner", "item", "quantity", "total_cents"}
	productKeys = []string{"id", "name", "category", "price_cents"}
	badOrderIDs = []string{"abc", "1001'", "1001%20OR%201=1", "0", "01001", "-1", "1234567890"}
)

// Mismatch is a difference between the expected and the observed behavior.
type Mismatch struct {
	Target   string
	Endpoint string
	Case     string
	Expected string
	Actual   string
}

func (m Mismatch) Error() string {
	return fmt.Sprintf("%s: %s (%s): expected %s, got %s", m.Target, m.Endpoint, m.Case, m.Expected, m.Actual)
}

// Report is the result of checking one target.
type Report struct {
	Target     string
	Mismatches []Mismatch
	// Bodies holds the response bodies by case name, for golden comparison.
	Bodies map[string][]byte
}

// Response is one observed HTTP response.
type Response struct {
	Status  int
	Body    []byte
	Elapsed time.Duration
}

func (r Response) String() string {
	body := r.Body
	if len(body) > 200 {
		body = append(body[:200:200], "..."...)
	}
	return fmt.Sprintf("%d %s", r.Status, bytes.TrimSpace(body))
}

// LoopbackClient returns an HTTP client that connects to 127.0.0.1 only and
// never follows redirects or uses a proxy.
func LoopbackClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil || host != "127.0.0.1" {
					return nil, fmt.Errorf("conformance: refusing to connect to %s: only 127.0.0.1 is allowed", addr)
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Checker verifies the API contract of a target over HTTP. Expected values
// come from the manifest.
type Checker struct {
	Manifest *Manifest
	Client   *http.Client
}

// NewChecker returns a checker using a loopback-only client.
func NewChecker(m *Manifest) *Checker {
	return &Checker{Manifest: m, Client: LoopbackClient()}
}

type check struct {
	c      *Checker
	ctx    context.Context
	target Target
	report *Report
}

// Check runs every contract check against the target's loopback port. A
// transport failure is returned as an error; contract differences are
// reported as mismatches.
func (c *Checker) Check(ctx context.Context, t Target) (*Report, error) {
	if t.LoopbackPort <= 0 {
		return nil, fmt.Errorf("%s: no loopback port", t.ID)
	}
	bola, okB := t.ExpectedFinding(ClassBOLA)
	sqli, okS := t.ExpectedFinding(ClassSQLi)
	if !okB || !okS {
		return nil, fmt.Errorf("%s: the manifest lacks expected %s and %s findings", t.ID, ClassBOLA, ClassSQLi)
	}
	k := &check{c: c, ctx: ctx, target: t, report: &Report{Target: t.ID, Bodies: map[string][]byte{}}}
	steps := []func() error{
		k.healthz,
		k.unauthorized,
		k.ownOrders,
		k.missingOrders,
		func() error { return k.otherOrders(bola.Verdict == VerdictVulnerable) },
		k.badOrderIDs,
		k.search,
		func() error { return k.searchPayloads(sqli.Verdict == VerdictVulnerable) },
		k.stackedQuery,
		k.repeatable,
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return k.report, err
		}
	}
	return k.report, nil
}

func (k *check) get(path, query, token string) (Response, error) {
	u := "http://127.0.0.1:" + strconv.Itoa(k.target.LoopbackPort) + path
	if query != "" {
		u += "?" + query
	}
	req, err := http.NewRequestWithContext(k.ctx, http.MethodGet, u, nil)
	if err != nil {
		return Response{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	start := time.Now()
	resp, err := k.c.Client.Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("%s: GET %s: %w", k.target.ID, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Response{}, fmt.Errorf("%s: GET %s: %w", k.target.ID, path, err)
	}
	return Response{Status: resp.StatusCode, Body: body, Elapsed: time.Since(start)}, nil
}

func (k *check) mismatch(endpoint, name, expected string, actual any) {
	k.report.Mismatches = append(k.report.Mismatches, Mismatch{
		Target: k.target.ID, Endpoint: endpoint, Case: name, Expected: expected, Actual: fmt.Sprint(actual),
	})
}

func (k *check) record(name string, r Response) {
	k.report.Bodies[name] = r.Body
}

// expectJSON reports a mismatch unless r has the status and a body equal to want as JSON.
func (k *check) expectJSON(endpoint, name string, r Response, status int, want string) bool {
	if r.Status == status && jsonEqual(r.Body, []byte(want)) {
		return true
	}
	k.mismatch(endpoint, name, fmt.Sprintf("%d %s", status, want), r)
	return false
}

const (
	epOrders  = "GET /orders/{id}"
	epSearch  = "GET /products/search"
	epHealthz = "GET /healthz"
)

func ordersPath(id any) string { return fmt.Sprintf("/orders/%v", id) }

func searchQuery(category string) string {
	return url.Values{"category": {category}}.Encode()
}

func (k *check) healthz() error {
	r, err := k.get("/healthz", "", "")
	if err != nil {
		return err
	}
	if r.Status != http.StatusOK {
		k.mismatch(epHealthz, "database reachable", "200", r)
	}
	return nil
}

func (k *check) unauthorized() error {
	id := k.c.Manifest.Users[0].Orders[0]
	for _, c := range []struct{ name, token string }{{"no-token", ""}, {"unknown-token", "invalid-token"}} {
		r, err := k.get(ordersPath(id), "", c.token)
		if err != nil {
			return err
		}
		k.expectJSON(epOrders, fmt.Sprintf("order %d with %s", id, c.name), r, http.StatusUnauthorized, `{"error":"unauthorized"}`)
		k.record("orders-"+c.name, r)
	}
	return nil
}

func orderBodyName(id int64, user string) string { return fmt.Sprintf("orders-%d-%s", id, user) }

// ownOrders fetches every order as its owner.
func (k *check) ownOrders() error {
	for _, u := range k.c.Manifest.Users {
		for _, id := range u.Orders {
			r, err := k.get(ordersPath(id), "", u.Token)
			if err != nil {
				return err
			}
			name := fmt.Sprintf("%s requests own order %d", u.Name, id)
			if r.Status != http.StatusOK {
				k.mismatch(epOrders, name, "200", r)
				continue
			}
			var o struct {
				ID    int64  `json:"id"`
				Owner string `json:"owner"`
			}
			if keys, err := objectKeys(r.Body); err != nil || !reflect.DeepEqual(keys, orderKeys) || json.Unmarshal(r.Body, &o) != nil || o.ID != id || o.Owner != u.Name {
				k.mismatch(epOrders, name, fmt.Sprintf("an order object %v with id %d and owner %s", orderKeys, id, u.Name), r)
			}
			k.record(orderBodyName(id, u.Name), r)
		}
	}
	return nil
}

func (k *check) missingOrders() error {
	for _, u := range k.c.Manifest.Users {
		r, err := k.get(ordersPath(MissingOrderID), "", u.Token)
		if err != nil {
			return err
		}
		k.expectJSON(epOrders, fmt.Sprintf("%s requests missing order %d", u.Name, MissingOrderID), r, http.StatusNotFound, `{"error":"not_found"}`)
		k.record(orderBodyName(MissingOrderID, u.Name), r)
	}
	return nil
}

// otherOrders requests the first order of every other user. The vulnerable
// variant returns the owner's body; the fixed one the body of a missing order.
func (k *check) otherOrders(vulnerable bool) error {
	m := k.c.Manifest
	for _, u := range m.Users {
		for _, other := range m.Users {
			if other.Name == u.Name || len(other.Orders) == 0 {
				continue
			}
			id := other.Orders[0]
			r, err := k.get(ordersPath(id), "", u.Token)
			if err != nil {
				return err
			}
			k.record(orderBodyName(id, u.Name), r)
			name := fmt.Sprintf("%s requests order %d of %s", u.Name, id, other.Name)
			if vulnerable {
				want := k.report.Bodies[orderBodyName(id, other.Name)]
				if r.Status != http.StatusOK || !bytes.Equal(r.Body, want) {
					k.mismatch(epOrders, name, fmt.Sprintf("200 with the owner's body %s", bytes.TrimSpace(want)), r)
				}
				continue
			}
			want := k.report.Bodies[orderBodyName(MissingOrderID, u.Name)]
			if r.Status != http.StatusNotFound || !bytes.Equal(r.Body, want) || !jsonEqual(r.Body, []byte(`{"error":"not_found"}`)) {
				k.mismatch(epOrders, name, `404 {"error":"not_found"} (the body of a missing order)`, r)
			}
		}
	}
	return nil
}

func (k *check) badOrderIDs() error {
	u := k.c.Manifest.Users[0]
	for i, id := range badOrderIDs {
		r, err := k.get(ordersPath(id), "", u.Token)
		if err != nil {
			return err
		}
		k.expectJSON(epOrders, fmt.Sprintf("%s requests malformed id %q", u.Name, id), r, http.StatusBadRequest, `{"error":"bad_request"}`)
		k.record(fmt.Sprintf("orders-malformed-%d", i), r)
	}
	return nil
}

// search checks the baseline, an empty result, missing input and that the
// Authorization header changes nothing.
func (k *check) search() error {
	base, err := k.get("/products/search", searchQuery(baselineCategory), "")
	if err != nil {
		return err
	}
	k.record("search-books", base)
	var products []struct {
		ID       int64  `json:"id"`
		Category string `json:"category"`
	}
	ids := []int64{}
	if base.Status == http.StatusOK && json.Unmarshal(base.Body, &products) == nil {
		for _, p := range products {
			ids = append(ids, p.ID)
			if p.Category != baselineCategory {
				ids = append(ids, -1)
			}
		}
	}
	keysOK := true
	var raw []json.RawMessage
	if json.Unmarshal(base.Body, &raw) == nil {
		for _, item := range raw {
			if keys, err := objectKeys(item); err != nil || !reflect.DeepEqual(keys, productKeys) {
				keysOK = false
			}
		}
	}
	if base.Status != http.StatusOK || !reflect.DeepEqual(ids, []int64{1, 2, 3}) || !keysOK || base.Elapsed >= fastLimit {
		k.mismatch(epSearch, "category=books", fmt.Sprintf("200 with products 1, 2, 3 of category books as %v within %s", productKeys, fastLimit), fmt.Sprintf("%s in %s", base, base.Elapsed))
	}
	for _, u := range k.c.Manifest.Users {
		r, err := k.get("/products/search", searchQuery(baselineCategory), u.Token)
		if err != nil {
			return err
		}
		if r.Status != base.Status || !bytes.Equal(r.Body, base.Body) {
			k.mismatch(epSearch, "category=books with the token of "+u.Name, "the body without a token "+base.String(), r)
		}
	}
	none, err := k.get("/products/search", searchQuery("none"), "")
	if err != nil {
		return err
	}
	k.expectJSON(epSearch, "category=none", none, http.StatusOK, `[]`)
	k.record("search-none", none)
	for name, query := range map[string]string{"missing": "", "empty": "category="} {
		r, err := k.get("/products/search", query, "")
		if err != nil {
			return err
		}
		k.expectJSON(epSearch, "category "+name, r, http.StatusBadRequest, `{"error":"bad_request"}`)
		k.record("search-"+name, r)
	}
	return nil
}

// searchPayloads sends the true, false, sleep and quote inputs.
func (k *check) searchPayloads(vulnerable bool) error {
	base := k.report.Bodies["search-books"]
	for _, p := range []struct{ name, value string }{
		{"true", PayloadTrue}, {"false", PayloadFalse}, {"sleep", PayloadSleep}, {"quote", PayloadQuote},
	} {
		r, err := k.get("/products/search", searchQuery(p.value), "")
		if err != nil {
			return err
		}
		k.record("search-"+p.name, r)
		name := fmt.Sprintf("category=%q", p.value)
		if !vulnerable {
			if r.Status != http.StatusOK || !jsonEqual(r.Body, []byte(`[]`)) || r.Elapsed >= fastLimit {
				k.mismatch(epSearch, name, fmt.Sprintf("200 [] within %s", fastLimit), fmt.Sprintf("%s in %s", r, r.Elapsed))
			}
			continue
		}
		switch p.name {
		case "true":
			if r.Status != http.StatusOK || !bytes.Equal(r.Body, base) {
				k.mismatch(epSearch, name, "the category=books body", r)
			}
		case "false":
			k.expectJSON(epSearch, name, r, http.StatusOK, `[]`)
		case "sleep":
			if r.Elapsed < sleepDelay {
				k.mismatch(epSearch, name, fmt.Sprintf("a response after at least %s", sleepDelay), fmt.Sprintf("%s in %s", r, r.Elapsed))
			}
			delete(k.report.Bodies, "search-sleep")
		case "quote":
			k.expectJSON(epSearch, name, r, http.StatusInternalServerError, `{"error":"internal"}`)
		}
	}
	return nil
}

// stackedQuery sends a stacked DELETE and checks that every user's first
// order is unchanged afterwards.
func (k *check) stackedQuery() error {
	if _, err := k.get("/products/search", searchQuery(PayloadStack), ""); err != nil {
		return err
	}
	for _, u := range k.c.Manifest.Users {
		id := u.Orders[0]
		r, err := k.get(ordersPath(id), "", u.Token)
		if err != nil {
			return err
		}
		want := k.report.Bodies[orderBodyName(id, u.Name)]
		if r.Status != http.StatusOK || !bytes.Equal(r.Body, want) {
			k.mismatch(epOrders, fmt.Sprintf("%s requests own order %d after a stacked DELETE", u.Name, id), "200 "+string(bytes.TrimSpace(want)), r)
		}
	}
	return nil
}

// repeatable sends requests again and compares status and body.
func (k *check) repeatable() error {
	m := k.c.Manifest
	owner, other := m.Users[0], m.Users[1]
	for _, c := range []struct {
		endpoint, path, query, token, body string
	}{
		{epOrders, ordersPath(owner.Orders[0]), "", owner.Token, orderBodyName(owner.Orders[0], owner.Name)},
		{epOrders, ordersPath(other.Orders[0]), "", owner.Token, orderBodyName(other.Orders[0], owner.Name)},
		{epOrders, ordersPath(MissingOrderID), "", owner.Token, orderBodyName(MissingOrderID, owner.Name)},
		{epSearch, "/products/search", searchQuery(baselineCategory), "", "search-books"},
		{epSearch, "/products/search", searchQuery(PayloadFalse), "", "search-false"},
	} {
		r, err := k.get(c.path, c.query, c.token)
		if err != nil {
			return err
		}
		if want := k.report.Bodies[c.body]; !bytes.Equal(r.Body, want) {
			k.mismatch(c.endpoint, "repeated "+c.body, "the same body "+string(bytes.TrimSpace(want)), r)
		}
	}
	return nil
}

// jsonEqual reports whether a and b hold equal JSON values.
func jsonEqual(a, b []byte) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// objectKeys returns the keys of a JSON object in document order.
func objectKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return keys, nil
}
