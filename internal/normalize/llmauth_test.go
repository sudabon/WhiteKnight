package normalize

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/sudabon/whiteknight/internal/model"
)

type llmCall struct {
	projectID, stage, purpose string
	messages                  []LLMMessage
	maxOutputTokens           int
}

// kindError is an LLM failure of a given kind.
type kindError struct{ kind string }

func (e kindError) Error() string { return "llm " + e.kind }

// fakeLLM answers each call with respond and records the calls.
type fakeLLM struct {
	unavailable bool
	respond     func(call int, in llmInput) (string, error)

	mu    sync.Mutex
	calls []llmCall
}

func (f *fakeLLM) Available() bool { return !f.unavailable }

func (f *fakeLLM) Complete(_ context.Context, projectID, stage, purpose string, messages []LLMMessage, maxOutputTokens int) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, llmCall{projectID, stage, purpose, messages, maxOutputTokens})
	n := len(f.calls)
	f.mu.Unlock()
	var in llmInput
	if len(messages) == 2 {
		if err := json.Unmarshal([]byte(messages[1].Content), &in); err != nil {
			return "", err
		}
	}
	return f.respond(n, in)
}

func (f *fakeLLM) FailureKind(err error) string {
	if k, ok := errors.AsType[kindError](err); ok {
		return k.kind
	}
	return ""
}

func answer(results ...string) func(int, llmInput) (string, error) {
	return func(int, llmInput) (string, error) {
		return `{"results":[` + strings.Join(results, ",") + `]}`, nil
	}
}

const llmDoc = `paths:
  /admin/users:
    get:
      summary: List users
      description: Administrators only.
      tags: [admin]
      parameters:
        - {name: limit, in: query, example: 25, schema: {type: integer}}
      responses: {'200': {description: ok}}
  /orders:
    get:
      security: [{bearerAuth: []}]
      responses: {'200': {description: ok}}
  /public:
    get:
      security: []
      responses: {'200': {description: ok}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`

func normalizeWithLLM(t *testing.T, llm AuthLLM, lim Limits, doc string) *model.CanonicalModel {
	t.Helper()
	m, err := (&Normalizer{LLM: llm, Limits: lim}).Normalize(context.Background(), testProjectID, []byte(doc))
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return m
}

func TestLLMAuth_InfersUnspecified(t *testing.T) {
	llm := &fakeLLM{respond: answer(`{"endpoint_id":"GET /admin/users","requires_auth":"required","schemes":["bearerAuth"],"roles":["admin"],"rationale":"admin path"}`)}
	m := normalizeWithLLM(t, llm, Limits{}, doc30(llmDoc))
	if len(llm.calls) != 1 {
		t.Fatalf("%d calls, want 1", len(llm.calls))
	}
	call := llm.calls[0]
	if call.projectID != testProjectID || call.stage != "investigating" || call.purpose != "normalize.auth_inference" {
		t.Errorf("call = %+v", call)
	}
	ep := mustEndpoint(t, m, "GET /admin/users")
	want := &model.InferredAuth{Status: model.AuthStatusRequired, Schemes: []string{"bearerAuth"}, Roles: []string{"admin"}, Rationale: "admin path", Origin: "llm"}
	if diff := cmp.Diff(want, ep.AuthInferred); diff != "" {
		t.Errorf("AuthInferred (-want +got):\n%s", diff)
	}
	if ep.AuthRequired.Status != model.AuthStatusUnspecified || ep.AuthRequired.Origin != model.AuthOriginUnspecified {
		t.Errorf("AuthRequired = %+v, want unspecified", ep.AuthRequired)
	}
	// Only unspecified endpoints are sent.
	var in llmInput
	if err := json.Unmarshal([]byte(call.messages[1].Content), &in); err != nil {
		t.Fatal(err)
	}
	if len(in.Endpoints) != 1 || in.Endpoints[0].ID != "GET /admin/users" || in.Endpoints[0].Summary != "List users" ||
		in.Endpoints[0].Description != "Administrators only." || in.Endpoints[0].Tags[0] != "admin" || in.Endpoints[0].Params[0] != "limit" {
		t.Errorf("sent endpoints = %+v", in.Endpoints)
	}
	if len(in.AuthSchemes) != 1 || in.AuthSchemes[0] != (llmScheme{Name: "bearerAuth", Type: "http"}) {
		t.Errorf("sent schemes = %+v", in.AuthSchemes)
	}
	if call.messages[0].Role != LLMRoleSystem || call.messages[1].Role != LLMRoleUser {
		t.Errorf("roles = %s, %s", call.messages[0].Role, call.messages[1].Role)
	}
	if countWarnings(m, WarnLLMUnavailable)+countWarnings(m, WarnLLMOutputRejected) != 0 {
		t.Errorf("warnings = %+v", m.Warnings)
	}
	// Apart from the estimate, the model equals the one built without the LLM.
	ep.AuthInferred = nil
	if diff := cmp.Diff(mustNormalize(t, doc30(llmDoc)), m, ignoreLLMWarnings); diff != "" {
		t.Errorf("the LLM changed more than the estimate (-without +with):\n%s", diff)
	}
}

var ignoreLLMWarnings = cmpopts.IgnoreSliceElements(func(w model.Warning) bool {
	return strings.HasPrefix(w.Code, "llm_")
})

func TestLLMAuth_ExplicitNotOverwritten(t *testing.T) {
	llm := &fakeLLM{respond: answer(
		`{"endpoint_id":"GET /orders","requires_auth":"none","schemes":[],"roles":[],"rationale":"looks public"}`,
		`{"endpoint_id":"GET /public","requires_auth":"required","schemes":["bearerAuth"],"roles":[],"rationale":"x"}`,
	)}
	m := normalizeWithLLM(t, llm, Limits{}, doc30(llmDoc))
	for _, id := range []string{"GET /orders", "GET /public", "GET /admin/users"} {
		if ep := mustEndpoint(t, m, id); ep.AuthInferred != nil {
			t.Errorf("%s AuthInferred = %+v, want none", id, ep.AuthInferred)
		}
	}
	if got := mustEndpoint(t, m, "GET /orders").AuthRequired.Status; got != model.AuthStatusRequired {
		t.Errorf("GET /orders status = %s", got)
	}
	ws := warningsWith(m, WarnLLMOutputRejected, "")
	if len(ws) != 2 || !strings.Contains(ws[0].Message+ws[1].Message, "GET /orders") ||
		!strings.Contains(ws[0].Message+ws[1].Message, "states the requirement") {
		t.Errorf("warnings = %+v", ws)
	}
}

func TestLLMAuth_UnknownSchemeRejected(t *testing.T) {
	llm := &fakeLLM{respond: answer(`{"endpoint_id":"GET /admin/users","requires_auth":"required","schemes":["sessionCookie"],"roles":[],"rationale":"cookie"}`)}
	m := normalizeWithLLM(t, llm, Limits{}, doc30(llmDoc))
	if ep := mustEndpoint(t, m, "GET /admin/users"); ep.AuthInferred != nil {
		t.Errorf("AuthInferred = %+v", ep.AuthInferred)
	}
	if ws := warningsWith(m, WarnLLMOutputRejected, ""); len(ws) != 1 || !strings.Contains(ws[0].Message, "sessionCookie") {
		t.Errorf("warnings = %+v", ws)
	}
}

func TestLLMAuth_InvalidJSONDiscardsBatch(t *testing.T) {
	doc := doc30(`paths:
  /a: {get: {responses: {'200': {description: ok}}}}
  /b: {get: {responses: {'200': {description: ok}}}}
`)
	for name, body := range map[string]string{
		"not JSON":       `{"results": [ {"endpoint_id": "GET /a", `,
		"trailing data":  `{"results":[{"endpoint_id":"GET /a","requires_auth":"none","schemes":[],"roles":[],"rationale":""}]} and more`,
		"unknown fields": `{"results":[{"endpoint_id":"GET /a","requires_auth":"none","admin":true}]}`,
		"wrong shape":    `{"results":{"GET /a":"none"}}`,
		"too large":      `{"results":[],"pad":"` + strings.Repeat("x", llmMaxResponseBytes) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			llm := &fakeLLM{respond: func(int, llmInput) (string, error) { return body, nil }}
			m := normalizeWithLLM(t, llm, Limits{}, doc)
			for _, ep := range m.Endpoints {
				if ep.AuthInferred != nil {
					t.Errorf("%s AuthInferred = %+v", ep.ID, ep.AuthInferred)
				}
			}
			if ws := warningsWith(m, WarnLLMOutputRejected, ""); len(ws) != 1 || !strings.Contains(ws[0].Message, "2 endpoints") {
				t.Errorf("warnings = %+v", ws)
			}
		})
	}
}

func TestLLMAuth_EntryValidation(t *testing.T) {
	doc := doc30(`paths:
  /a: {get: {responses: {'200': {description: ok}}}}
  /b: {get: {responses: {'200': {description: ok}}}}
  /c: {get: {responses: {'200': {description: ok}}}}
  /d: {get: {responses: {'200': {description: ok}}}}
  /e: {get: {responses: {'200': {description: ok}}}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`)
	roles := make([]string, 11)
	for i := range roles {
		roles[i] = fmt.Sprintf("%q", fmt.Sprintf("r%d", i))
	}
	llm := &fakeLLM{respond: func(int, llmInput) (string, error) {
		return "```json\n" + `{"results":[
			{"endpoint_id":"GET /a","requires_auth":"none","schemes":[],"roles":[],"rationale":"public"},
			{"endpoint_id":"GET /a","requires_auth":"required","schemes":[],"roles":[],"rationale":"again"},
			{"endpoint_id":"GET /b","requires_auth":"unknown","schemes":[],"roles":[],"rationale":"?"},
			{"endpoint_id":"GET /c","requires_auth":"required","schemes":[],"roles":[` + strings.Join(roles, ",") + `],"rationale":"many"},
			{"endpoint_id":"GET /d","requires_auth":"required","schemes":["bearerAuth"],"roles":[],"rationale":"` + strings.Repeat("x", 501) + `"},
			{"endpoint_id":"GET /e","requires_auth":"maybe","schemes":[],"roles":[],"rationale":""},
			{"endpoint_id":"GET /nowhere","requires_auth":"none","schemes":[],"roles":[],"rationale":""}
		]}` + "\n```", nil
	}}
	m := normalizeWithLLM(t, llm, Limits{}, doc)
	if got := mustEndpoint(t, m, "GET /a").AuthInferred; got == nil || got.Status != model.AuthStatusNone || got.Rationale != "public" {
		t.Errorf("GET /a AuthInferred = %+v, want the first result", got)
	}
	for _, id := range []string{"GET /b", "GET /c", "GET /d", "GET /e"} {
		if got := mustEndpoint(t, m, id).AuthInferred; got != nil {
			t.Errorf("%s AuthInferred = %+v, want none", id, got)
		}
	}
	// The duplicate, the role overflow, the long rationale, the bad state and the unknown endpoint.
	if n := countWarnings(m, WarnLLMOutputRejected); n != 5 {
		t.Errorf("%d rejections, want 5: %+v", n, m.Warnings)
	}
}

func TestLLMAuth_Truncated(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("paths:\n")
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		sb.WriteString("  /" + p + ": {get: {responses: {'200': {description: ok}}}}\n")
	}
	var sent [][]string
	llm := &fakeLLM{respond: func(_ int, in llmInput) (string, error) {
		var ids, results []string
		for _, e := range in.Endpoints {
			ids = append(ids, e.ID)
			results = append(results, `{"endpoint_id":"`+e.ID+`","requires_auth":"none","schemes":[],"roles":[],"rationale":""}`)
		}
		sent = append(sent, ids)
		return `{"results":[` + strings.Join(results, ",") + `]}`, nil
	}}
	m := normalizeWithLLM(t, llm, Limits{MaxLLMTargets: 3, LLMBatchSize: 2}, doc30(sb.String()))
	if want := [][]string{{"GET /a", "GET /b"}, {"GET /c"}}; !cmp.Equal(sent, want) {
		t.Errorf("batches = %v, want %v", sent, want)
	}
	for _, ep := range m.Endpoints {
		if inferred := ep.AuthInferred != nil; inferred != (ep.ID <= "GET /c") {
			t.Errorf("%s inferred = %t", ep.ID, inferred)
		}
	}
	if ws := warningsWith(m, WarnLLMInferenceTruncated, ""); len(ws) != 1 || !strings.Contains(ws[0].Message, "5 endpoints") {
		t.Errorf("warnings = %+v", m.Warnings)
	}
}

func TestLLMAuth_PromptExcludesExamplesAndSchemas(t *testing.T) {
	long := strings.Repeat("d", 600)
	doc := doc30(`paths:
  /users/{id}:
    put:
      description: ` + long + `
      parameters:
        - {name: id, in: path, required: true, example: EXAMPLE-VALUE-7731, schema: {type: integer, minimum: 4242}}
        - name: mode
          in: query
          examples: {first: {value: EXAMPLES-VALUE-1}}
          schema: {type: string, enum: [ENUM-VALUE-1], default: DEFAULT-VALUE-1}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                email: {type: string, format: SCHEMA-FORMAT-99, pattern: 'PATTERN-XYZ', example: SCHEMA-EXAMPLE-5}
      responses:
        '200':
          description: ok
          content: {application/json: {schema: {$ref: '#/components/schemas/User'}}}
components:
  schemas:
    User: {type: object, properties: {secretField: {type: string}}}
`)
	llm := &fakeLLM{respond: answer()}
	normalizeWithLLM(t, llm, Limits{}, doc)
	if len(llm.calls) != 1 {
		t.Fatalf("%d calls", len(llm.calls))
	}
	var sent strings.Builder
	for _, msg := range llm.calls[0].messages {
		sent.WriteString(msg.Content)
	}
	for _, forbidden := range []string{"EXAMPLE-VALUE-7731", "EXAMPLES-VALUE-1", "ENUM-VALUE-1", "DEFAULT-VALUE-1", "SCHEMA-EXAMPLE-5",
		"SCHEMA-FORMAT-99", "PATTERN-XYZ", "4242", "secretField", `"properties"`, `"schema"`, "integer"} {
		if strings.Contains(sent.String(), forbidden) {
			t.Errorf("the prompt contains %q", forbidden)
		}
	}
	var in llmInput
	if err := json.Unmarshal([]byte(llm.calls[0].messages[1].Content), &in); err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(in.Endpoints[0].Description); n != 500 {
		t.Errorf("description has %d characters, want 500", n)
	}
	if got := in.Endpoints[0].Params; !cmp.Equal(got, []string{"id", "mode", "email"}) {
		t.Errorf("params = %v", got)
	}
}

func TestLLMAuth_Disabled(t *testing.T) {
	llm := &fakeLLM{unavailable: true, respond: answer()}
	m := normalizeWithLLM(t, llm, Limits{}, doc30(llmDoc))
	if len(llm.calls) != 0 {
		t.Errorf("%d calls to a disabled LLM", len(llm.calls))
	}
	for _, ep := range m.Endpoints {
		if ep.AuthInferred != nil {
			t.Errorf("%s AuthInferred = %+v", ep.ID, ep.AuthInferred)
		}
	}
	mustWarn(t, m, WarnLLMUnavailable, "")
	without := mustNormalize(t, doc30(llmDoc))
	if diff := cmp.Diff(without, m, ignoreLLMWarnings); diff != "" {
		t.Errorf("model differs from the one without LLM (-without +disabled):\n%s", diff)
	}
	// Without endpoints to infer, there is nothing to report.
	m = normalizeWithLLM(t, llm, Limits{}, doc30("security: []\npaths: {/a: {get: {responses: {'200': {description: ok}}}}}\n"))
	if countWarnings(m, WarnLLMUnavailable) != 0 {
		t.Errorf("warnings = %+v", m.Warnings)
	}
}

func TestLLMAuth_Timeout(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("paths:\n")
	for _, p := range []string{"a", "b", "c"} {
		sb.WriteString("  /" + p + ": {get: {responses: {'200': {description: ok}}}}\n")
	}
	llm := &fakeLLM{respond: func(int, llmInput) (string, error) { return "", kindError{"timeout"} }}
	m := normalizeWithLLM(t, llm, Limits{LLMBatchSize: 1}, doc30(sb.String()))
	if len(llm.calls) != 1 {
		t.Errorf("%d calls, want the inference to stop after the first failure", len(llm.calls))
	}
	for _, ep := range m.Endpoints {
		if ep.AuthInferred != nil {
			t.Errorf("%s AuthInferred = %+v", ep.ID, ep.AuthInferred)
		}
	}
	if ws := warningsWith(m, WarnLLMUnavailable, ""); len(ws) != 1 || !strings.Contains(ws[0].Message, "timeout") {
		t.Errorf("warnings = %+v", ws)
	}
	// Other failure kinds behave the same way.
	for _, kind := range []string{"unavailable", "upstream_error", "invalid_response", "masking_failed", "invalid_request", ""} {
		llm := &fakeLLM{respond: func(int, llmInput) (string, error) { return "", kindError{kind} }}
		m := normalizeWithLLM(t, llm, Limits{}, doc30(sb.String()))
		if countWarnings(m, WarnLLMUnavailable) != 1 {
			t.Errorf("%q: warnings = %+v", kind, m.Warnings)
		}
	}
}

func TestLLMAuth_Canceled(t *testing.T) {
	llm := &fakeLLM{respond: func(int, llmInput) (string, error) { return "", kindError{"canceled"} }}
	m, err := (&Normalizer{LLM: llm}).Normalize(context.Background(), testProjectID, []byte(doc30(llmDoc)))
	if m != nil || err == nil || IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want no model and a non-input error", m, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	llm = &fakeLLM{respond: func(int, llmInput) (string, error) {
		cancel()
		return "", errors.New("transport closed")
	}}
	m, err = (&Normalizer{LLM: llm}).Normalize(ctx, testProjectID, []byte(doc30(llmDoc)))
	if m != nil || !errors.Is(err, context.Canceled) || IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want no model and the cancellation", m, err)
	}
}
