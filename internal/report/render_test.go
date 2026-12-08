package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/yuin/goldmark"
	"golang.org/x/net/html"

	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

var updateGolden = flag.Bool("update-golden", false, "update golden test files")

func buildFullSampleDocument(t *testing.T, generation int, generatedAt time.Time, generatedBy string) *Document {
	t.Helper()

	projID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	created := project.StateCreated
	investigating := project.StateInvestigating
	awaiting := project.StateAwaitingApproval
	verifying := project.StateVerifying
	base := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)

	proj := &project.Project{
		ID:                projID,
		Name:              "shop-api",
		StartURL:          "https://api.example.com",
		AllowedAPIDomains: []string{"api.example.com"},
		State:             project.StateReporting,
		Transitions: []project.Transition{
			{From: nil, To: project.StateCreated, At: project.Timestamp(base), Actor: "alice"},
			{From: &created, To: project.StateInvestigating, At: project.Timestamp(base.Add(5 * time.Minute)), Actor: "alice"},
			{From: &investigating, To: project.StateAwaitingApproval, At: project.Timestamp(base.Add(10 * time.Minute)), Actor: "system"},
			{From: &awaiting, To: project.StateVerifying, At: project.Timestamp(base.Add(15 * time.Minute)), Actor: "alice"},
			{From: &verifying, To: project.StateReporting, At: project.Timestamp(base.Add(25 * time.Minute)), Actor: "system"},
		},
	}

	p0 := 0
	audit1 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	audit2 := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	timeoutErr := "timeout"

	c := NewCollector(CollectorDeps{
		EngineVersion: "0.1.0",
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "bola-order-1",
					Class:             "bola",
					EndpointID:        "GET /orders/{id}",
					Source:            &SourceLocation{File: "handler.go", Line: 42},
					TentativeSeverity: "high",
					Verdict:           VerdictVulnerable,
					Reasoning:         "userB accessed userA order #2 with HTTP 200",
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:          1,
							PlanIndex:    &p0,
							AuthContext:  "anonymous",
							AuditEventID: &audit1,
							StartedAt:    project.Timestamp(base.Add(16 * time.Minute)),
							DurationMS:   10,
							Request: &RawHTTPRequest{
								Method: "GET",
								URL:    "https://api.example.com/orders/2",
							},
							Response: &RawHTTPResponse{
								Status: 401,
								Body:   []byte(`{"error":"unauthorized"}`),
							},
						},
						{
							Seq:          2,
							PlanIndex:    &p0,
							AuthContext:  "userB",
							AuditEventID: &audit2,
							StartedAt:    project.Timestamp(base.Add(16*time.Minute + time.Second)),
							DurationMS:   12,
							Request: &RawHTTPRequest{
								Method: "GET",
								URL:    "https://api.example.com/orders/2",
							},
							Response: &RawHTTPResponse{
								Status: 200,
								Body:   []byte(`{"id":2,"owner":"userA"}`),
							},
						},
					},
				},
				{
					CandidateID:       "sqli-search-1",
					Class:             "injection_sqli",
					EndpointID:        "GET /search",
					Source:            &SourceLocation{File: "search.go", Line: 18},
					TentativeSeverity: "high",
					Verdict:           VerdictInconclusive,
					ReasonCode:        "verify_timeout",
					Reasoning:         "baseline timed out",
					LLMNote:           &VerificationNoteInput{Origin: "llm", Text: "verify query latency manually", Model: "fake-llm-1"},
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:         1,
							AuthContext: "anonymous",
							StartedAt:   project.Timestamp(base.Add(17 * time.Minute)),
							DurationMS:  5000,
							Request:     &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/search?q=1"},
							ErrorKind:   &timeoutErr,
						},
					},
				},
				{
					CandidateID:       "bola-safe-1",
					Class:             "bola",
					EndpointID:        "GET /profile",
					Verdict:           VerdictNotVulnerable,
					EvidenceAvailable: true,
				},
			},
		},
		Investigation: fakeInvestigationSource{
			inv: &InvestigationInput{
				Endpoints: []EndpointInput{
					{ID: "GET /orders/{id}", Method: "GET", Path: "/orders/{id}", Handler: &SourceLocation{File: "handler.go", Line: 40}},
					{ID: "GET /search", Method: "GET", Path: "/search", Handler: &SourceLocation{File: "search.go", Line: 12}},
					{ID: "GET /reports", Method: "GET", Path: "/reports", Handler: nil},
				},
				Candidates: []CandidateInput{
					{ID: "bola-order-1", Class: "bola", EndpointID: "GET /orders/{id}", Source: &SourceLocation{File: "handler.go", Line: 42}, Rationale: "no owner check on order lookup", TentativeSeverity: "high"},
					{ID: "sqli-search-1", Class: "injection_sqli", EndpointID: "GET /search", Source: &SourceLocation{File: "search.go", Line: 18}, Rationale: "raw SQL concat", TentativeSeverity: "high"},
					{ID: "bola-safe-1", Class: "bola", EndpointID: "GET /profile"},
					{ID: "bola-unapproved-1", Class: "bola", EndpointID: "GET /reports", Source: &SourceLocation{File: "reports.go", Line: 5}},
				},
				Warnings: []WarningInput{
					{Code: "unsupported_route_pattern", Message: "dynamic route skipped", File: "routes.go", Line: 30},
					{Code: "endpoint_without_handler", Message: "no handler matched", EndpointID: "GET /reports"},
				},
			},
		},
		Statuses: fakeStatusSource{
			items: map[string]CandidateStatusInput{
				"bola-order-1":      {CandidateID: "bola-order-1", Approved: true, Approvable: true, PlanNotes: []string{"fetch userA order"}},
				"bola-unapproved-1": {CandidateID: "bola-unapproved-1", Approved: false, Approvable: true},
			},
		},
		AuthContexts: fakeAuthInfoSource{
			items: []AuthContextInfoInput{
				{Name: "userB", Kind: "bearer", Headers: []string{"Authorization"}},
			},
		},
		Secrets: mask.NoSecrets{},
	})

	doc, _, err := c.Collect(t.Context(), CollectParams{
		Project:     proj,
		Generation:  generation,
		GeneratedAt: generatedAt,
		GeneratedBy: generatedBy,
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	return doc
}

func compileReportV1Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	var raw any
	if err := json.Unmarshal(SchemaV1JSON, &raw); err != nil {
		t.Fatalf("unmarshal embedded schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("report-v1.schema.json", raw); err != nil {
		t.Fatalf("add schema resource: %v", err)
	}
	sch, err := compiler.Compile("report-v1.schema.json")
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return sch
}

func TestJSONSchemaConformance(t *testing.T) {
	t.Parallel()

	sch := compileReportV1Schema(t)
	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")

	out, err := RenderJSON(doc)
	if err != nil {
		t.Fatalf("RenderJSON() error = %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal rendered json: %v", err)
	}
	if err := sch.Validate(parsed); err != nil {
		t.Fatalf("JSON failed v1.0 schema validation: %v", err)
	}

	if parsed["schema_version"] != "1.0" {
		t.Errorf("schema_version = %v, want 1.0", parsed["schema_version"])
	}
	findings, ok := parsed["findings"].([]any)
	if !ok || len(findings) == 0 {
		t.Fatalf("findings = %T %v, want non-empty slice", parsed["findings"], parsed["findings"])
	}
	first, ok := findings[0].(map[string]any)
	if !ok {
		t.Fatalf("findings[0] = %T, want map", findings[0])
	}
	sev, ok := first["severity"].(map[string]any)
	if !ok {
		t.Fatalf("severity = %T, want map", first["severity"])
	}
	cvss, ok := sev["cvss"].(map[string]any)
	if !ok {
		t.Fatalf("cvss = %T, want map", sev["cvss"])
	}
	if cvss["base_score"] != 6.5 {
		t.Errorf("bola base_score = %v (%T), want 6.5", cvss["base_score"], cvss["base_score"])
	}

	// Unknown property must fail schema validation (additionalProperties: false).
	parsed["unexpected_extra_field"] = "forbidden"
	if err := sch.Validate(parsed); err == nil {
		t.Errorf("expected schema validation failure when unknown property is added")
	}
}

func TestJSONGolden(t *testing.T) {
	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	got, err := RenderJSON(doc)
	if err != nil {
		t.Fatalf("RenderJSON() error = %v", err)
	}
	assertGolden(t, filepath.Join("testdata", "render_golden.json"), got)
}

func TestMarkdownGolden(t *testing.T) {
	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	got, err := RenderMarkdown(doc)
	if err != nil {
		t.Fatalf("RenderMarkdown() error = %v", err)
	}
	assertGolden(t, filepath.Join("testdata", "render_golden.md"), got)
}

func TestHTMLGolden(t *testing.T) {
	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	got, err := RenderHTML(doc)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}
	assertGolden(t, filepath.Join("testdata", "render_golden.html"), got)
}

func TestMarkdownSafety(t *testing.T) {
	t.Parallel()

	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	maliciousBody := "line1\n```\n<script>alert(1)</script>\n```\nline2"
	maliciousRationale := "[click](javascript:alert(1)) ![x](https://evil.example/x.png)"

	doc.Project.Name = "[evil](javascript:alert(1)) <script>alert(9)</script>"
	doc.Findings[0].Rationale = maliciousRationale
	doc.Findings[0].Evidence.Exchanges[1].Response.Body = &Body{
		Encoding: BodyEncodingUTF8,
		Content:  maliciousBody,
	}
	llmTxt := "[llm](javascript:alert(2))\n```\n<script>alert(3)</script>"
	disc := llmRemediationDisclaimer
	doc.Findings[0].Remediation.LLM = LLMRemediation{
		Status:     LLMStatusGenerated,
		Text:       &llmTxt,
		Disclaimer: &disc,
	}

	mdBytes, err := RenderMarkdown(doc)
	if err != nil {
		t.Fatalf("RenderMarkdown() error = %v", err)
	}

	var renderedHTML bytes.Buffer
	gm := goldmark.New() // Pure CommonMark, no extensions.
	if convErr := gm.Convert(mdBytes, &renderedHTML); convErr != nil {
		t.Fatalf("goldmark.Convert() error = %v", convErr)
	}

	root, err := html.Parse(bytes.NewReader(renderedHTML.Bytes()))
	if err != nil {
		t.Fatalf("html.Parse() error = %v", err)
	}

	var scriptCount, aCount, imgCount int
	var preBlocks []string
	walkHTML(root, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch strings.ToLower(n.Data) {
		case "script":
			scriptCount++
		case "a":
			aCount++
		case "img":
			imgCount++
		case "pre":
			preBlocks = append(preBlocks, collectNodeText(n))
		}
	})

	if scriptCount != 0 {
		t.Errorf("CommonMark HTML contained %d <script> elements, want 0", scriptCount)
	}
	if aCount != 0 {
		t.Errorf("CommonMark HTML contained %d <a> elements, want 0", aCount)
	}
	if imgCount != 0 {
		t.Errorf("CommonMark HTML contained %d <img> elements, want 0", imgCount)
	}

	foundFullBodyInOnePre := false
	for _, pre := range preBlocks {
		if strings.Contains(pre, maliciousBody) {
			foundFullBodyInOnePre = true
			break
		}
	}
	if !foundFullBodyInOnePre {
		t.Errorf("malicious body with triple backticks was not contained intact inside a single <pre> block")
	}
}

func TestHTMLSafety(t *testing.T) {
	t.Parallel()

	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	xssBody := `<script>alert(1)</script><img src=x onerror=alert(2)>`
	xssProj := `"><svg onload=alert(1)>`
	xssLLM := `<a href="javascript:alert(1)">修正</a>`

	doc.Project.Name = xssProj
	doc.Findings[0].Evidence.Exchanges[1].Response.Body = &Body{
		Encoding: BodyEncodingUTF8,
		Content:  xssBody,
	}
	disc := llmRemediationDisclaimer
	doc.Findings[0].Remediation.LLM = LLMRemediation{
		Status:     LLMStatusGenerated,
		Text:       &xssLLM,
		Disclaimer: &disc,
	}

	out, err := RenderHTML(doc)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	root, err := html.Parse(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("html.Parse() error = %v", err)
	}

	var forbiddenElems, forbiddenAttrs int
	walkHTML(root, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		tag := strings.ToLower(n.Data)
		if tag == "script" || tag == "svg" || tag == "a" || tag == "img" {
			forbiddenElems++
			t.Errorf("forbidden element <%s> found in HTML output", tag)
		}
		for _, attr := range n.Attr {
			key := strings.ToLower(attr.Key)
			if strings.HasPrefix(key, "on") || key == "href" || key == "src" {
				forbiddenAttrs++
				t.Errorf("forbidden attribute %s=%q found on <%s>", attr.Key, attr.Val, tag)
			}
		}
	})

	if forbiddenElems != 0 || forbiddenAttrs != 0 {
		t.Fatalf("HTML safety violations: elems=%d attrs=%d", forbiddenElems, forbiddenAttrs)
	}

	fullText := collectNodeText(root)
	for _, wantText := range []string{xssBody, xssProj, xssLLM} {
		if !strings.Contains(fullText, wantText) {
			t.Errorf("expected text %q to appear as readable text in HTML", wantText)
		}
	}
}

func TestHTMLCSPHash(t *testing.T) {
	t.Parallel()

	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")
	out, err := RenderHTML(doc)
	if err != nil {
		t.Fatalf("RenderHTML() error = %v", err)
	}

	root, err := html.Parse(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("html.Parse() error = %v", err)
	}

	var metaCSP, styleBody string
	walkHTML(root, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch strings.ToLower(n.Data) {
		case "meta":
			var httpEquiv, content string
			for _, a := range n.Attr {
				if strings.EqualFold(a.Key, "http-equiv") {
					httpEquiv = a.Val
				}
				if strings.EqualFold(a.Key, "content") {
					content = a.Val
				}
			}
			if strings.EqualFold(httpEquiv, "Content-Security-Policy") {
				metaCSP = content
			}
		case "style":
			styleBody = collectNodeText(n)
		}
	})

	if metaCSP == "" {
		t.Fatal("missing Content-Security-Policy meta tag in HTML")
	}
	if !strings.Contains(metaCSP, "default-src 'none'") {
		t.Errorf("meta CSP missing default-src 'none': %q", metaCSP)
	}
	if strings.Contains(metaCSP, "script-src") {
		t.Errorf("meta CSP must not allow script-src: %q", metaCSP)
	}
	sum := sha256.Sum256([]byte(styleBody))
	wantStyleSrc := "style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(metaCSP, wantStyleSrc) {
		t.Errorf("meta CSP %q does not contain expected %q", metaCSP, wantStyleSrc)
	}
	if !strings.Contains(HTMLHeaderCSP(), "frame-ancestors 'none'") || !strings.Contains(HTMLHeaderCSP(), "sandbox") {
		t.Errorf("HTMLHeaderCSP = %q, want frame-ancestors 'none' and sandbox", HTMLHeaderCSP())
	}
}

func TestNoTrustedTemplateTypes(t *testing.T) {
	t.Parallel()

	forbidden := map[string]bool{
		"HTML":     true,
		"HTMLAttr": true,
		"CSS":      true,
		"JS":       true,
		"JSStr":    true,
		"URL":      true,
		"Srcset":   true,
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		templateAliases := map[string]bool{}
		for _, imp := range file.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "html/template" {
				alias := "template"
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				templateAliases[alias] = true
			}
		}
		if len(templateAliases) == 0 {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if templateAliases[ident.Name] && forbidden[sel.Sel.Name] {
				t.Errorf("%s uses forbidden trusted template type %s.%s", name, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestFormatsConsistent(t *testing.T) {
	t.Parallel()

	doc := buildFullSampleDocument(t, 1, time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), "alice")

	jsonOut, err := RenderJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	mdOut, err := RenderMarkdown(doc)
	if err != nil {
		t.Fatal(err)
	}
	htmlOut, err := RenderHTML(doc)
	if err != nil {
		t.Fatal(err)
	}

	mdStr := string(mdOut)
	htmlStr := string(htmlOut)
	jsonStr := string(jsonOut)

	// Vulnerable & inconclusive IDs must appear in the same relative order across all 3 formats.
	orderedIDs := []string{"bola-order-1", "sqli-search-1"}
	for name, content := range map[string]string{
		"json":     jsonStr,
		"markdown": mdStr,
		"html":     htmlStr,
	} {
		// Note: Markdown escapes hyphens in inline text (`bola\-order\-1`), so unescape `\-` for order check.
		normalized := strings.ReplaceAll(content, `\-`, "-")
		prevIdx := -1
		for _, id := range orderedIDs {
			idx := strings.Index(normalized, id)
			if idx < 0 {
				t.Errorf("%s missing candidate ID %q", name, id)
				continue
			}
			if idx < prevIdx {
				t.Errorf("%s candidate ID %q appeared out of order", name, id)
			}
			prevIdx = idx
		}
		if strings.Contains(normalized, "bola-safe-1") {
			t.Errorf("%s leaked not_vulnerable candidate detail", name)
		}
		// Warning codes present in all 3 formats.
		for _, warnCode := range []string{"unsupported_route_pattern", "endpoint_without_handler"} {
			if !strings.Contains(strings.ReplaceAll(normalized, `\_`, "_"), warnCode) {
				t.Errorf("%s missing warning code %q", name, warnCode)
			}
		}
	}
}

func TestRenderDeterministic(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)

	doc1 := buildFullSampleDocument(t, 1, t1, "alice")
	doc2 := buildFullSampleDocument(t, 2, t2, "bob")

	for _, format := range AllFormats() {
		// Rendering the exact same Document twice must be byte-identical.
		a, err := Render(doc1, format)
		if err != nil {
			t.Fatalf("Render(%s) #1: %v", format, err)
		}
		b, err := Render(doc1, format)
		if err != nil {
			t.Fatalf("Render(%s) #2: %v", format, err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("Render(%s) is not byte-identical across repeated calls", format)
		}

		// Varying only generation, generated_at, generated_by must match everywhere else.
		c, err := Render(doc2, format)
		if err != nil {
			t.Fatalf("Render(%s) doc2: %v", format, err)
		}
		normA := normalizeGenerationMetadata(format, a, 1, t1, "alice")
		normC := normalizeGenerationMetadata(format, c, 2, t2, "bob")
		if !bytes.Equal(normA, normC) {
			t.Errorf("Render(%s) differed outside generation/generated_at/generated_by", format)
		}
	}
}

func normalizeGenerationMetadata(format Format, raw []byte, gen int, ts time.Time, actor string) []byte {
	if format == FormatJSON {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return raw
		}
		delete(m, "generation")
		delete(m, "generated_at")
		delete(m, "generated_by")
		out, _ := json.Marshal(m)
		return out
	}
	s := string(raw)
	tsStr := formatTimestamp(ts)
	genStr := strconv.Itoa(gen)
	if format == FormatMarkdown {
		s = strings.ReplaceAll(s, "| 世代番号 | "+genStr+" |", "| 世代番号 | <GEN> |")
		s = strings.ReplaceAll(s, EscapeMarkdownInline(tsStr), "<TS>")
		s = strings.ReplaceAll(s, EscapeMarkdownInline(actor), "<ACTOR>")
		return []byte(s)
	}
	s = strings.ReplaceAll(s, "<tr><th>世代番号</th><td>"+genStr+"</td></tr>", "<tr><th>世代番号</th><td><GEN></td></tr>")
	s = strings.ReplaceAll(s, tsStr, "<TS>")
	s = strings.ReplaceAll(s, "<tr><th>生成者</th><td>"+actor+"</td></tr>", "<tr><th>生成者</th><td><ACTOR></td></tr>")
	return []byte(s)
}

func assertGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // test helper reads fixed golden files under testdata.
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden mismatch for %s", path)
	}
}

func walkHTML(n *html.Node, fn func(*html.Node)) {
	fn(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkHTML(c, fn)
	}
}

func collectNodeText(n *html.Node) string {
	var b strings.Builder
	var rec func(*html.Node)
	rec = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			rec(c)
		}
	}
	rec(n)
	return b.String()
}
