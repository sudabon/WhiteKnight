//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// Manifest models testdata/targets/manifest.yaml (version 1).
type Manifest struct {
	Version int              `yaml:"version"`
	Network ManifestNetwork  `yaml:"network"`
	Users   []ManifestUser   `yaml:"users"`
	Targets []ManifestTarget `yaml:"targets"`
}

type ManifestNetwork struct {
	Name   string `yaml:"name"`
	Subnet string `yaml:"subnet"`
}

type ManifestUser struct {
	Name   string `yaml:"name"`
	Role   string `yaml:"role"`
	Token  string `yaml:"token"`
	Orders []int  `yaml:"orders"`
}

type ManifestTarget struct {
	ID       string             `yaml:"id"`
	Lang     string             `yaml:"lang"`
	Variant  string             `yaml:"variant"`
	Runnable bool               `yaml:"runnable"`
	Dir      string             `yaml:"dir"`
	Service  string             `yaml:"service"`
	Host     string             `yaml:"host"`
	Port     int                `yaml:"port"`
	OpenAPI  string             `yaml:"openapi"`
	Expected []ManifestExpected `yaml:"expected"`
}

type ManifestExpected struct {
	Class   string        `yaml:"class"`
	Method  string        `yaml:"method"`
	Path    string        `yaml:"path"`
	Param   string        `yaml:"param"`
	Verdict string        `yaml:"verdict"`
	Sink    *ManifestSink `yaml:"sink"`
}

type ManifestSink struct {
	File   string `yaml:"file"`
	Line   int    `yaml:"line"`
	Anchor string `yaml:"anchor"`
}

func loadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // manifest path comes from test fixture configuration
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	var m Manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	return &m, nil
}

func (m *Manifest) findTarget(lang, variant string) (*ManifestTarget, bool) {
	for i := range m.Targets {
		if m.Targets[i].Lang == lang && m.Targets[i].Variant == variant {
			return &m.Targets[i], true
		}
	}
	return nil, false
}

func (m *Manifest) runnableLangs() []string {
	var langs []string
	for _, tgt := range m.Targets {
		if tgt.Runnable && !slices.Contains(langs, tgt.Lang) {
			langs = append(langs, tgt.Lang)
		}
	}
	return langs
}

// deriveOpenAPI replaces the top-level `servers` block with a single server URL
// and optionally removes the top-level `security` block while keeping every
// other line in the YAML document byte-for-byte identical.
func deriveOpenAPI(src []byte, newServerURL string, removeTopLevelSecurity bool) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("parse openapi yaml: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("openapi yaml root must be a mapping")
	}
	root := doc.Content[0]

	lines := splitLinesPreserveNewline(string(src))
	type keySpan struct {
		name      string
		startLine int // 1-based inclusive
		endLine   int // 1-based exclusive
	}
	var spans []keySpan
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i]
		spans = append(spans, keySpan{
			name:      k.Value,
			startLine: k.Line,
		})
	}
	for i := range spans {
		if i+1 < len(spans) {
			spans[i].endLine = spans[i+1].startLine
		} else {
			spans[i].endLine = len(lines) + 1
		}
	}

	lineEnding := "\n"
	if bytes.Contains(src, []byte("\r\n")) {
		lineEnding = "\r\n"
	}

	var serversSpan, securitySpan *keySpan
	for i := range spans {
		switch spans[i].name {
		case "servers":
			serversSpan = &spans[i]
		case "security":
			securitySpan = &spans[i]
		}
	}
	if serversSpan == nil {
		return nil, errors.New("openapi yaml does not contain top-level servers key")
	}

	var out strings.Builder
	for lineNum := 1; lineNum <= len(lines); lineNum++ {
		if lineNum == serversSpan.startLine {
			out.WriteString("servers:")
			out.WriteString(lineEnding)
			out.WriteString("  - url: ")
			out.WriteString(newServerURL)
			out.WriteString(lineEnding)
			lineNum = serversSpan.endLine - 1
			continue
		}
		if removeTopLevelSecurity && securitySpan != nil && lineNum == securitySpan.startLine {
			lineNum = securitySpan.endLine - 1
			continue
		}
		out.WriteString(lines[lineNum-1])
	}

	result := []byte(out.String())
	var check map[string]any
	if err := yaml.Unmarshal(result, &check); err != nil {
		return nil, fmt.Errorf("derived openapi yaml is invalid: %w", err)
	}
	if removeTopLevelSecurity {
		if _, exists := check["security"]; exists {
			return nil, errors.New("derived openapi yaml still contains top-level security")
		}
	}
	return result, nil
}

func splitLinesPreserveNewline(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i+1])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// API DTOs

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details []struct {
			Field  string `json:"field"`
			Reason string `json:"reason"`
		} `json:"details"`
	} `json:"error"`
}

type apiStatusError struct {
	Status int
	Code   string
	Body   string
}

func (e *apiStatusError) Error() string {
	return fmt.Sprintf("HTTP %d (code=%q): %s", e.Status, e.Code, e.Body)
}

type projectMetadata struct {
	Name                 string   `json:"name"`
	StartURL             string   `json:"start_url"`
	AllowedAPIDomains    []string `json:"allowed_api_domains"`
	AllowedInternalCIDRs []string `json:"allowed_internal_cidrs,omitempty"`
}

type projectResponse struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	StartURL             string   `json:"start_url"`
	AllowedAPIDomains    []string `json:"allowed_api_domains"`
	AllowedInternalCIDRs []string `json:"allowed_internal_cidrs"`
	State                string   `json:"state"`
	Failure              *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"failure"`
}

type authContextRequest struct {
	Name           string              `json:"name"`
	Kind           string              `json:"kind"`
	Secret         string              `json:"secret"`
	KnownObjectIDs map[string][]string `json:"known_object_ids,omitempty"`
}

type candidatesResponse struct {
	ProjectID  string          `json:"project_id"`
	State      string          `json:"state"`
	Candidates []candidateView `json:"candidates"`
}

type candidateView struct {
	ID       string `json:"id"`
	Class    string `json:"class"`
	Endpoint struct {
		ID           string `json:"id"`
		Method       string `json:"method"`
		PathTemplate string `json:"path_template"`
	} `json:"endpoint"`
	SourceRef struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"source_ref"`
	Destructive        bool `json:"destructive"`
	Approvable         bool `json:"approvable"`
	UnapprovableReason *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"unapprovable_reason"`
	Plan     *candidatePlan     `json:"plan"`
	Approval *candidateApproval `json:"approval"`
}

type candidatePlan struct {
	BaseURL  string               `json:"base_url"`
	PlanHash string               `json:"plan_hash"`
	Requests []plannedRequestView `json:"requests"`
}

type plannedRequestView struct {
	AuthCtx string `json:"auth_ctx"`
	Method  string `json:"method"`
	URL     string `json:"url"`
}

type candidateApproval struct {
	Status     string  `json:"status"`
	ApprovedBy *string `json:"approved_by"`
	PlanHash   *string `json:"plan_hash"`
	Via        *string `json:"via"`
}

type approvalCandidateInput struct {
	ID                 string `json:"id"`
	PlanHash           string `json:"plan_hash,omitempty"`
	ConfirmDestructive bool   `json:"confirm_destructive,omitempty"`
}

type approvalRequest struct {
	Classes    []string                 `json:"classes,omitempty"`
	Candidates []approvalCandidateInput `json:"candidates,omitempty"`
}

type approvalResponse struct {
	ApprovedTotal int `json:"approved_total"`
}

type findingsResponse struct {
	ProjectID string `json:"project_id"`
	State     string `json:"state"`
	Summary   *struct {
		Vulnerable    int `json:"vulnerable"`
		NotVulnerable int `json:"not_vulnerable"`
		Inconclusive  int `json:"inconclusive"`
	} `json:"summary"`
	Findings []findingView `json:"findings"`
}

type findingView struct {
	ID          string `json:"id"`
	CandidateID string `json:"candidate_id"`
	Class       string `json:"class"`
	EndpointID  string `json:"endpoint_id"`
	SourceRef   struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"source_ref"`
	Verdict       string  `json:"verdict"`
	ReasonCode    *string `json:"reason_code"`
	Reasoning     *string `json:"reasoning"`
	PlanHash      string  `json:"plan_hash"`
	ExchangeCount int     `json:"exchange_count"`
}

type findingDetailResponse struct {
	findingView
	Exchanges []evidenceExchangeView `json:"exchanges"`
}

type evidenceExchangeView struct {
	Seq             int     `json:"seq"`
	PlanIndex       *int    `json:"plan_index"`
	AuthCtx         string  `json:"auth_ctx"`
	AuditExchangeID *string `json:"audit_exchange_id"`
	Request         *struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
	Response *struct {
		Status int `json:"status"`
	} `json:"response"`
	ErrorKind *string `json:"error_kind"`
}

type reportGenerateRequest struct {
	Formats []string `json:"formats,omitempty"`
}

type reportGenerateResponse struct {
	ProjectID   string   `json:"project_id"`
	Generation  int      `json:"generation"`
	GeneratedAt string   `json:"generated_at"`
	GeneratedBy string   `json:"generated_by"`
	State       string   `json:"state"`
	Formats     []string `json:"formats"`
}

type auditPageResponse struct {
	Events     []auditEvent `json:"events"`
	NextCursor *string      `json:"next_cursor"`
}

type auditActor struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type auditEvent struct {
	ID         string          `json:"id"`
	ProjectID  string          `json:"project_id"`
	Type       string          `json:"type"`
	OccurredAt string          `json:"occurred_at"`
	Actor      auditActor      `json:"actor"`
	Summary    json.RawMessage `json:"summary"`
	Detail     json.RawMessage `json:"detail"`
}

type llmUsageCounts struct {
	Calls          int64 `json:"calls"`
	Succeeded      int64 `json:"succeeded"`
	Failed         int64 `json:"failed"`
	InputTokens    int64 `json:"input_tokens"`
	OutputTokens   int64 `json:"output_tokens"`
	EstimatedCalls int64 `json:"estimated_calls"`
	DurationMS     int64 `json:"duration_ms"`
}

type llmStageUsage struct {
	Stage string `json:"stage"`
	llmUsageCounts
}

type llmCostForecast struct {
	Pricing     string      `json:"pricing"`
	Currency    string      `json:"currency"`
	InputPer1M  json.Number `json:"input_per_1m"`
	OutputPer1M json.Number `json:"output_per_1m"`
	Total       json.Number `json:"total"`
	ByStage     struct {
		Investigating json.Number `json:"investigating"`
		Verifying     json.Number `json:"verifying"`
		Reporting     json.Number `json:"reporting"`
	} `json:"by_stage"`
}

type llmUsageResponse struct {
	ProjectID     string            `json:"project_id"`
	LLMEnabled    bool              `json:"llm_enabled"`
	Model         string            `json:"model"`
	Totals        llmUsageCounts    `json:"totals"`
	ByStage       []llmStageUsage   `json:"by_stage"`
	HasEstimated  bool              `json:"has_estimated"`
	CostForecasts []llmCostForecast `json:"cost_forecasts"`
}

type fakeLLMStats struct {
	Requests         int64 `json:"requests"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

type canaryRecord struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(baseURL, token string) *apiClient {
	return &apiClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 2 * time.Minute},
	}
}

func (c *apiClient) do(ctx context.Context, method, path string, body io.Reader, contentType string, auth bool) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body) //nolint:gosec // E2E test client targets configured engine URL
	if err != nil {
		return 0, nil, nil, err
	}
	if auth && c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req) //nolint:gosec // E2E test client targets configured engine URL
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func parseAPIError(status int, raw []byte) *apiStatusError {
	var env apiErrorEnvelope
	_ = json.Unmarshal(raw, &env)
	return &apiStatusError{
		Status: status,
		Code:   env.Error.Code,
		Body:   strings.TrimSpace(string(raw)),
	}
}

func decodeJSONStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func (c *apiClient) createProject(ctx context.Context, meta projectMetadata, sourceZipPath string, openapiYAML []byte) (*projectResponse, error) {
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	zipBytes, err := os.ReadFile(sourceZipPath) //nolint:gosec // source zip path comes from test fixture directory
	if err != nil {
		return nil, fmt.Errorf("read source zip %s: %w", sourceZipPath, err)
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if writeErr := mw.WriteField("metadata", string(metaBytes)); writeErr != nil {
		return nil, writeErr
	}
	zipPart, err := mw.CreateFormFile("source_zip", filepath.Base(sourceZipPath))
	if err != nil {
		return nil, err
	}
	if _, writeErr := zipPart.Write(zipBytes); writeErr != nil {
		return nil, writeErr
	}
	oaPart, err := mw.CreateFormFile("openapi_yaml", "openapi.yaml")
	if err != nil {
		return nil, err
	}
	if _, writeErr := oaPart.Write(openapiYAML); writeErr != nil {
		return nil, writeErr
	}
	if closeErr := mw.Close(); closeErr != nil {
		return nil, closeErr
	}

	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects", &buf, mw.FormDataContentType(), true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, parseAPIError(status, raw)
	}
	var out projectResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) getProject(ctx context.Context, id string) (*projectResponse, error) {
	status, _, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+id, nil, "", true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, parseAPIError(status, raw)
	}
	var out projectResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) createAuthContext(ctx context.Context, projectID string, reqBody authContextRequest) error {
	payload, err := json.Marshal(reqBody) //nolint:gosec // API request intentionally submits test auth context credential
	if err != nil {
		return err
	}
	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/auth-contexts", bytes.NewReader(payload), "application/json", true)
	if err != nil {
		return err
	}
	if status != http.StatusCreated {
		return parseAPIError(status, raw)
	}
	return nil
}

func (c *apiClient) startInvestigate(ctx context.Context, projectID string) error {
	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/investigate", nil, "", true)
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return parseAPIError(status, raw)
	}
	return nil
}

func (c *apiClient) pollProject(ctx context.Context, projectID string, timeout time.Duration, stopStates ...string) (*projectResponse, error) {
	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		proj, err := c.getProject(pollCtx, projectID)
		if err != nil {
			return nil, err
		}
		if slices.Contains(stopStates, proj.State) || proj.State == "failed" || proj.State == "cancelled" {
			return proj, nil
		}
		select {
		case <-pollCtx.Done():
			return proj, fmt.Errorf("timed out waiting for project %s state in %v (last=%s): %w", projectID, stopStates, proj.State, pollCtx.Err())
		case <-ticker.C:
		}
	}
}

func (c *apiClient) listCandidates(ctx context.Context, projectID string) (*candidatesResponse, []byte, error) {
	status, _, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/candidates", nil, "", true)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, raw, parseAPIError(status, raw)
	}
	var out candidatesResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

func (c *apiClient) approve(ctx context.Context, projectID string, reqBody approvalRequest) (*approvalResponse, error) {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/approvals", bytes.NewReader(payload), "application/json", true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, parseAPIError(status, raw)
	}
	var out approvalResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) startVerify(ctx context.Context, projectID string) error {
	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/verify", nil, "", true)
	if err != nil {
		return err
	}
	if status != http.StatusAccepted {
		return parseAPIError(status, raw)
	}
	return nil
}

func (c *apiClient) listFindings(ctx context.Context, projectID string) (*findingsResponse, []byte, error) {
	status, _, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/findings", nil, "", true)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, raw, parseAPIError(status, raw)
	}
	var out findingsResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

func (c *apiClient) getFindingDetail(ctx context.Context, projectID, findingID string) (*findingDetailResponse, []byte, error) {
	status, _, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/findings/"+findingID, nil, "", true)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, raw, parseAPIError(status, raw)
	}
	var out findingDetailResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

func (c *apiClient) generateReport(ctx context.Context, projectID string, formats []string) (*reportGenerateResponse, error) {
	payload, err := json.Marshal(reportGenerateRequest{Formats: formats})
	if err != nil {
		return nil, err
	}
	status, _, raw, err := c.do(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/report", bytes.NewReader(payload), "application/json", true)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, parseAPIError(status, raw)
	}
	var out reportGenerateResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) getReport(ctx context.Context, projectID, format string) ([]byte, http.Header, error) {
	status, hdr, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/report/"+format, nil, "", true)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, hdr, parseAPIError(status, raw)
	}
	return raw, hdr, nil
}

func (c *apiClient) listAllAudit(ctx context.Context, projectID string, types []string) ([]auditEvent, error) {
	var all []auditEvent
	cursor := ""
	for pageNum := 0; pageNum < 1000; pageNum++ {
		q := url.Values{}
		if len(types) > 0 {
			q.Set("type", strings.Join(types, ","))
		}
		q.Set("limit", "500")
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		path := "/api/v1/projects/" + projectID + "/audit?" + q.Encode()
		status, _, raw, err := c.do(ctx, http.MethodGet, path, nil, "", true)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, parseAPIError(status, raw)
		}
		var page auditPageResponse
		if err := decodeJSONStrict(raw, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Events...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			return all, nil
		}
		cursor = *page.NextCursor
	}
	return nil, errors.New("audit pagination exceeded 1000 pages")
}

func (c *apiClient) getLLMUsage(ctx context.Context, projectID string) (*llmUsageResponse, []byte, error) {
	status, _, raw, err := c.do(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/llm-usage", nil, "", true)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, raw, parseAPIError(status, raw)
	}
	var out llmUsageResponse
	if err := decodeJSONStrict(raw, &out); err != nil {
		return nil, raw, err
	}
	return &out, raw, nil
}

func fetchFakeLLMStats(ctx context.Context, fakeLLMBaseURL string) (*fakeLLMStats, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(fakeLLMBaseURL, "/")+"/__wk/stats", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fake llm stats HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var stats fakeLLMStats
	if err := json.Unmarshal(raw, &stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

func fetchCanaryRecords(ctx context.Context, canaryAdminURL string) ([]canaryRecord, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(canaryAdminURL, "/")+"/records", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("canary records HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var records []canaryRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		return nil, err
	}
	return records, nil
}

func intSliceToStrings(nums []int) []string {
	out := make([]string, len(nums))
	for i, n := range nums {
		out[i] = strconv.Itoa(n)
	}
	return out
}

func TestHelpers(t *testing.T) {
	t.Run("multipart upload and auth header", func(t *testing.T) {
		var gotAuth string
		var gotParts []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			mr, err := r.MultipartReader()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for {
				part, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				gotParts = append(gotParts, part.FormName())
				_, _ = io.Copy(io.Discard, part)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"proj-1","name":"demo","state":"created"}`))
		}))
		defer srv.Close()

		zipPath := filepath.Join(t.TempDir(), "source.zip")
		if err := os.WriteFile(zipPath, []byte("PK\x03\x04"), 0o600); err != nil {
			t.Fatal(err)
		}
		client := newAPIClient(srv.URL, "secret-token-value")
		proj, err := client.createProject(t.Context(), projectMetadata{
			Name:              "demo",
			StartURL:          "http://example.invalid/",
			AllowedAPIDomains: []string{"example.invalid"},
		}, zipPath, []byte("openapi: 3.0.3\n"))
		if err != nil {
			t.Fatalf("createProject: %v", err)
		}
		if proj.ID != "proj-1" {
			t.Fatalf("proj.ID = %q, want proj-1", proj.ID)
		}
		if gotAuth != "Bearer secret-token-value" {
			t.Fatalf("Authorization = %q, want Bearer secret-token-value", gotAuth)
		}
		wantParts := []string{"metadata", "source_zip", "openapi_yaml"}
		if !slices.Equal(gotParts, wantParts) {
			t.Fatalf("multipart parts = %v, want %v", gotParts, wantParts)
		}
	})

	t.Run("audit cursor pagination across 3 pages", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok-pages" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			cursor := r.URL.Query().Get("cursor")
			w.Header().Set("Content-Type", "application/json")
			switch cursor {
			case "":
				_, _ = w.Write([]byte(`{"events":[{"id":"e1","type":"http_exchange"},{"id":"e2","type":"http_exchange"}],"next_cursor":"c2"}`))
			case "c2":
				_, _ = w.Write([]byte(`{"events":[{"id":"e3","type":"scope_decision"}],"next_cursor":"c3"}`))
			case "c3":
				_, _ = w.Write([]byte(`{"events":[{"id":"e4","type":"approval"}],"next_cursor":null}`))
			default:
				http.Error(w, "unexpected cursor", http.StatusBadRequest)
			}
		}))
		defer srv.Close()

		client := newAPIClient(srv.URL, "tok-pages")
		events, err := client.listAllAudit(t.Context(), "p-1", []string{"http_exchange", "scope_decision", "approval"})
		if err != nil {
			t.Fatalf("listAllAudit: %v", err)
		}
		if len(events) != 4 {
			t.Fatalf("len(events) = %d, want 4", len(events))
		}
		gotIDs := []string{events[0].ID, events[1].ID, events[2].ID, events[3].ID}
		wantIDs := []string{"e1", "e2", "e3", "e4"}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("event IDs = %v, want %v", gotIDs, wantIDs)
		}
	})

	t.Run("deriveOpenAPI preserves all other bytes", func(t *testing.T) {
		const prefix = "openapi: 3.0.3\ninfo:\n  title: Orders API\n  version: 1.0.0\n"
		const origServers = "servers:\n  - url: http://wk-target-go-echo-a:8080\n"
		const origSecurity = "security:\n  - bearerAuth: []\n"
		const suffix = "paths:\n  /orders/{id}:\n    get:\n      tags: [orders]\n      responses:\n        '200':\n          description: OK\n"
		src := []byte(prefix + origServers + origSecurity + suffix)

		replacedOnly, err := deriveOpenAPI(src, "http://wk-e2e-canary:8080", false)
		if err != nil {
			t.Fatalf("deriveOpenAPI(replace only): %v", err)
		}
		wantReplaced := prefix + "servers:\n  - url: http://wk-e2e-canary:8080\n" + origSecurity + suffix
		if string(replacedOnly) != wantReplaced {
			t.Fatalf("replace-only mismatch:\ngot:\n%s\nwant:\n%s", string(replacedOnly), wantReplaced)
		}

		noSecurity, err := deriveOpenAPI(src, "http://wk-e2e-canary:8080", true)
		if err != nil {
			t.Fatalf("deriveOpenAPI(drop security): %v", err)
		}
		wantNoSec := prefix + "servers:\n  - url: http://wk-e2e-canary:8080\n" + suffix
		if string(noSecurity) != wantNoSec {
			t.Fatalf("drop-security mismatch:\ngot:\n%s\nwant:\n%s", string(noSecurity), wantNoSec)
		}
	})
}
