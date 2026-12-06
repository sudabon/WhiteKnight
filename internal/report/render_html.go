package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"

	"github.com/sudabon/whiteknight/internal/project"
)

//go:embed html/report.html.tmpl
var reportHTMLTemplateSource string

var (
	reportHTMLTemplate *template.Template
	htmlMetaCSP        string
	htmlHeaderCSP      string
)

func init() {
	styleContent := extractStyleElement(reportHTMLTemplateSource)
	sum := sha256.Sum256([]byte(styleContent))
	hashB64 := base64.StdEncoding.EncodeToString(sum[:])

	htmlMetaCSP = fmt.Sprintf("default-src 'none'; style-src 'sha256-%s'; img-src 'none'; base-uri 'none'; form-action 'none'", hashB64)
	htmlHeaderCSP = htmlMetaCSP + "; frame-ancestors 'none'; sandbox"

	funcs := template.FuncMap{
		"add1":             func(i int) int { return i + 1 },
		"join":             strings.Join,
		"formatTS":         func(ts project.Timestamp) string { return formatTimestamp(ts.Time()) },
		"formatOptTS":      formatOptionalTimestamp,
		"formatLoc":        formatSourceLocation,
		"formatSeverity":   formatSeveritySummary,
		"formatReq":        formatRawHTTPRequest,
		"formatResp":       formatRawHTTPResponse,
		"formatObserved":   formatObserved,
		"formatWarnTarget": formatWarningTarget,
		"derefStr": func(p *string, fallback string) string {
			if p == nil || *p == "" {
				return fallback
			}
			return *p
		},
	}

	reportHTMLTemplate = template.Must(template.New("report.html.tmpl").Funcs(funcs).Parse(reportHTMLTemplateSource))
}

func extractStyleElement(src string) string {
	const openTag = "<style>"
	const closeTag = "</style>"
	start := strings.Index(src, openTag)
	if start < 0 {
		panic("report: html template missing <style> element")
	}
	start += len(openTag)
	end := strings.Index(src[start:], closeTag)
	if end < 0 {
		panic("report: html template missing </style> element")
	}
	return src[start : start+end]
}

// HTMLMetaCSP returns the Content-Security-Policy declared inside the HTML document.
func HTMLMetaCSP() string {
	return htmlMetaCSP
}

// HTMLHeaderCSP returns the Content-Security-Policy sent on HTTP GET responses for HTML reports.
func HTMLHeaderCSP() string {
	return htmlHeaderCSP
}

type htmlTemplateData struct {
	Doc     *Document
	MetaCSP string
}

// RenderHTML renders doc into a self-contained, contextually escaped HTML report.
func RenderHTML(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("report: nil document")
	}
	var buf bytes.Buffer
	if err := reportHTMLTemplate.Execute(&buf, htmlTemplateData{
		Doc:     doc,
		MetaCSP: htmlMetaCSP,
	}); err != nil {
		return nil, fmt.Errorf("report: execute html template: %w", err)
	}
	return buf.Bytes(), nil
}
