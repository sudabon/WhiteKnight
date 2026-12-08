package report

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/sudabon/whiteknight/internal/project"
)

// EscapeMarkdownInline neutralizes line breaks and all CommonMark-escapable
// ASCII punctuation so untrusted inline text can never form raw HTML, links,
// images, headings, lists, or table separators.
func EscapeMarkdownInline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")

	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if isCommonMarkEscapable(ch) {
			b.WriteByte('\\')
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isCommonMarkEscapable(ch byte) bool {
	switch ch {
	case '!', '"', '#', '$', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
		':', ';', '<', '=', '>', '?', '@', '[', '\\', ']', '^', '_', '`', '{', '|', '}', '~':
		return true
	default:
		return false
	}
}

// MarkdownCodeBlock wraps content in a fenced code block whose backtick fence
// is strictly longer than any consecutive backtick run in content (minimum 3).
func MarkdownCodeBlock(info, content string) string {
	maxRun := 0
	curRun := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fenceLen := max(3, maxRun+1)
	fence := strings.Repeat("`", fenceLen)

	var b strings.Builder
	b.WriteString(fence)
	b.WriteString(info)
	b.WriteByte('\n')
	b.WriteString(content)
	if len(content) > 0 && !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(fence)
	b.WriteByte('\n')
	return b.String()
}

// RenderMarkdown renders doc into a safe, deterministic Markdown report.
func RenderMarkdown(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("report: nil document")
	}

	var buf bytes.Buffer
	w := func(format string, args ...any) {
		fmt.Fprintf(&buf, format, args...)
	}

	w("# 脆弱性診断レポート\n\n")

	// 1. 診断概要
	w("## 診断概要\n\n")
	w("| 項目 | 値 |\n")
	w("|---|---|\n")
	w("| プロジェクト ID | %s |\n", EscapeMarkdownInline(doc.Project.ID))
	w("| プロジェクト名 | %s |\n", EscapeMarkdownInline(doc.Project.Name))
	w("| 開始 URL | %s |\n", EscapeMarkdownInline(doc.Project.StartURL))
	w("| 許可 API ドメイン | %s |\n", EscapeMarkdownInline(strings.Join(doc.Project.AllowedAPIDomains, ", ")))
	w("| 検証開始時刻 | %s |\n", EscapeMarkdownInline(formatOptionalTimestamp(doc.Project.VerificationStartedAt)))
	w("| 検証終了時刻 | %s |\n", EscapeMarkdownInline(formatOptionalTimestamp(doc.Project.VerificationFinishedAt)))
	w("| 世代番号 | %d |\n", doc.Generation)
	w("| 生成時刻 | %s |\n", EscapeMarkdownInline(formatTimestamp(doc.GeneratedAt.Time())))
	w("| 生成者 | %s |\n", EscapeMarkdownInline(doc.GeneratedBy))
	w("| エンジン版 | %s |\n", EscapeMarkdownInline(doc.EngineVersion))
	w("| スキーマ版 | %s |\n", EscapeMarkdownInline(doc.SchemaVersion))
	w("\n")

	w("### 件数サマリ\n\n")
	w("| 判定 | 件数 |\n")
	w("|---|---:|\n")
	w("| vulnerable | %d |\n", doc.Summary.Vulnerable)
	w("| inconclusive | %d |\n", doc.Summary.Inconclusive)
	w("| not\\_vulnerable | %d |\n", doc.Summary.NotVulnerable)
	w("\n")

	w("### 重大度別件数（vulnerable）\n\n")
	w("| 重大度 | 件数 |\n")
	w("|---|---:|\n")
	w("| critical | %d |\n", doc.Summary.BySeverity.Critical)
	w("| high | %d |\n", doc.Summary.BySeverity.High)
	w("| medium | %d |\n", doc.Summary.BySeverity.Medium)
	w("| low | %d |\n", doc.Summary.BySeverity.Low)
	w("| none | %d |\n", doc.Summary.BySeverity.None)
	w("\n")

	if len(doc.Summary.ByClass) > 0 {
		w("### クラス別件数\n\n")
		w("| クラス | vulnerable | inconclusive | not\\_vulnerable |\n")
		w("|---|---:|---:|---:|\n")
		for _, cs := range doc.Summary.ByClass {
			w("| %s | %d | %d | %d |\n", EscapeMarkdownInline(cs.Class), cs.Vulnerable, cs.Inconclusive, cs.NotVulnerable)
		}
		w("\n")
	}

	// 2. 所見 (vulnerable)
	w("## 所見\n\n")
	if len(doc.Findings) == 0 {
		w("脆弱性（vulnerable）は検出されませんでした。\n\n")
	} else {
		for i, f := range doc.Findings {
			writeMarkdownFinding(&buf, i+1, f)
		}
	}

	// 3. 判定保留 (inconclusive)
	w("## 判定保留\n\n")
	if len(doc.InconclusiveFindings) == 0 {
		w("判定保留（inconclusive）の所見はありません。\n\n")
	} else {
		for i, f := range doc.InconclusiveFindings {
			writeMarkdownFinding(&buf, i+1, f)
		}
	}

	// 4. 非該当 (not_vulnerable) — counts only
	w("## 非該当\n\n")
	w("非該当（not\\_vulnerable）の総件数: %d\n\n", doc.Summary.NotVulnerable)
	if len(doc.Summary.ByClass) > 0 {
		w("| クラス | 非該当件数 |\n")
		w("|---|---:|\n")
		for _, cs := range doc.Summary.ByClass {
			w("| %s | %d |\n", EscapeMarkdownInline(cs.Class), cs.NotVulnerable)
		}
		w("\n")
	}

	// 5. 診断カバレッジ
	w("## 診断カバレッジ\n\n")
	w("- OpenAPI エンドポイント総数: %d\n", doc.Coverage.EndpointsTotal)
	w("- ハンドラ対応済みエンドポイント数: %d\n\n", doc.Coverage.EndpointsWithHandler)

	w("### 調査警告の種別別件数\n\n")
	if len(doc.Coverage.WarningCounts) == 0 {
		w("調査警告はありません（0 件）。\n\n")
	} else {
		w("| 種別コード | 件数 |\n")
		w("|---|---:|\n")
		for _, wc := range doc.Coverage.WarningCounts {
			w("| %s | %d |\n", EscapeMarkdownInline(wc.Code), wc.Count)
		}
		w("\n")
	}

	w("### 調査警告一覧\n\n")
	if doc.Coverage.WarningsTruncated {
		w("警告が %d 件を超えたため、先頭 %d 件のみを掲載しています（種別別件数は全件集計です）。\n\n", MaxCoverageWarnings, MaxCoverageWarnings)
	}
	if len(doc.Coverage.Warnings) == 0 {
		w("警告はありません。\n\n")
	} else {
		w("| 種別コード | ソース位置 / エンドポイント | 説明 |\n")
		w("|---|---|---|\n")
		for _, cw := range doc.Coverage.Warnings {
			loc := formatWarningTarget(cw)
			w("| %s | %s | %s |\n",
				EscapeMarkdownInline(cw.Code),
				EscapeMarkdownInline(loc),
				EscapeMarkdownInline(cw.Message),
			)
		}
		w("\n")
	}

	w("### 候補のクラス別集計\n\n")
	if len(doc.Coverage.Candidates) == 0 {
		w("候補はありません。\n\n")
	} else {
		w("| クラス | 総数 | 検証済み | vulnerable | inconclusive | not\\_vulnerable |\n")
		w("|---|---:|---:|---:|---:|---:|\n")
		for _, cc := range doc.Coverage.Candidates {
			w("| %s | %d | %d | %d | %d | %d |\n",
				EscapeMarkdownInline(cc.Class), cc.Total, cc.Verified, cc.Vulnerable, cc.Inconclusive, cc.NotVulnerable)
		}
		w("\n")
	}

	w("### 未検証の候補\n\n")
	if len(doc.Coverage.UnverifiedCandidates) == 0 {
		w("未検証の候補はありません。\n\n")
	} else {
		w("| 候補 ID | クラス | エンドポイント | ソース位置 | 理由区分 | 理由コード | 詳細 |\n")
		w("|---|---|---|---|---|---|---|\n")
		for _, uv := range doc.Coverage.UnverifiedCandidates {
			rc := "-"
			if uv.ReasonCode != nil {
				rc = *uv.ReasonCode
			}
			w("| %s | %s | %s | %s | %s | %s | %s |\n",
				EscapeMarkdownInline(uv.CandidateID),
				EscapeMarkdownInline(uv.Class),
				EscapeMarkdownInline(uv.EndpointID),
				EscapeMarkdownInline(formatSourceLocation(uv.Source)),
				EscapeMarkdownInline(uv.Reason),
				EscapeMarkdownInline(rc),
				EscapeMarkdownInline(uv.Detail),
			)
		}
		w("\n")
	}

	// 6. プレースホルダ一覧
	w("## 認証プレースホルダ一覧\n\n")
	if len(doc.Placeholders) == 0 {
		w("使用した認証プレースホルダはありません。\n\n")
	} else {
		w("| プレースホルダ | 認証コンテキスト | 種別 | 付与ヘッダ |\n")
		w("|---|---|---|---|\n")
		for _, ph := range doc.Placeholders {
			w("| %s | %s | %s | %s |\n",
				EscapeMarkdownInline(ph.Placeholder),
				EscapeMarkdownInline(ph.AuthContext),
				EscapeMarkdownInline(ph.Kind),
				EscapeMarkdownInline(strings.Join(ph.Headers, ", ")),
			)
		}
		w("\n")
	}

	// 7. 注意事項
	w("## 注意事項\n\n")
	for _, n := range doc.Notices {
		w("- %s\n", EscapeMarkdownInline(n))
	}

	return buf.Bytes(), nil
}

func writeMarkdownFinding(buf *bytes.Buffer, idx int, f Finding) {
	w := func(format string, args ...any) {
		fmt.Fprintf(buf, format, args...)
	}

	w("### %d\\. %s — %s\n\n", idx, EscapeMarkdownInline(f.CandidateID), EscapeMarkdownInline(f.ClassName))
	w("| 項目 | 値 |\n")
	w("|---|---|\n")
	w("| 候補 ID | %s |\n", EscapeMarkdownInline(f.CandidateID))
	w("| 判定 | %s |\n", EscapeMarkdownInline(f.Verdict))
	w("| 脆弱性クラス | %s \\(%s\\) |\n", EscapeMarkdownInline(f.ClassName), EscapeMarkdownInline(f.Class))
	w("| 重大度 | %s |\n", EscapeMarkdownInline(formatSeveritySummary(f.Severity)))
	w("| 重大度注記 | %s |\n", EscapeMarkdownInline(f.Severity.Note))
	w("| 対象エンドポイント | %s \\(%s %s\\) |\n",
		EscapeMarkdownInline(f.Endpoint.ID),
		EscapeMarkdownInline(f.Endpoint.Method),
		EscapeMarkdownInline(f.Endpoint.Path),
	)
	w("| 該当ソース位置 | %s |\n", EscapeMarkdownInline(formatSourceLocation(f.Source)))
	w("| ハンドラ位置 | %s |\n", EscapeMarkdownInline(formatSourceLocation(f.Handler)))
	w("\n")

	if f.InconclusiveReason != nil {
		w("#### 判定保留の理由\n\n")
		w("- コード: %s\n\n", EscapeMarkdownInline(f.InconclusiveReason.Code))
		buf.WriteString(MarkdownCodeBlock("text", f.InconclusiveReason.Message))
		buf.WriteByte('\n')
	}

	if f.VerificationNote != nil {
		w("#### 検証時の参考注記（LLM 生成・判定ではありません）\n\n")
		w("%s\n\n", EscapeMarkdownInline(f.VerificationNote.Disclaimer))
		buf.WriteString(MarkdownCodeBlock("text", f.VerificationNote.Text))
		buf.WriteByte('\n')
	}

	if f.Rationale != "" {
		w("#### 疑わしいとした根拠（Rationale）\n\n")
		buf.WriteString(MarkdownCodeBlock("text", f.Rationale))
		buf.WriteByte('\n')
	}

	if f.Reasoning != "" {
		w("#### 判定根拠\n\n")
		buf.WriteString(MarkdownCodeBlock("text", f.Reasoning))
		buf.WriteByte('\n')
	}

	// 証拠
	w("#### 証拠\n\n")
	if !f.Evidence.Available {
		errMsg := EvidenceErrorDecryptionFailed
		if f.Evidence.Error != nil {
			errMsg = *f.Evidence.Error
		}
		w("証拠を利用できません（理由: %s）。\n\n", EscapeMarkdownInline(errMsg))
	} else if len(f.Evidence.Exchanges) == 0 {
		w("記録された交信はありません。\n\n")
	} else {
		for _, ex := range f.Evidence.Exchanges {
			auditID := "-"
			if ex.AuditEventID != nil {
				auditID = *ex.AuditEventID
			}
			w("##### 交信 %d（認証: %s、監査イベント ID: %s、所要時間: %d ms）\n\n",
				ex.Seq,
				EscapeMarkdownInline(ex.AuthContext),
				EscapeMarkdownInline(auditID),
				ex.DurationMS,
			)
			if ex.Request != nil {
				w("リクエスト:\n\n")
				buf.WriteString(MarkdownCodeBlock("http", formatRawHTTPRequest(ex.Request)))
				buf.WriteByte('\n')
			}
			if ex.Response != nil {
				w("レスポンス:\n\n")
				buf.WriteString(MarkdownCodeBlock("http", formatRawHTTPResponse(ex.Response)))
				buf.WriteByte('\n')
			} else if ex.Error != nil {
				w("エラー: %s\n\n", EscapeMarkdownInline(*ex.Error))
			}
		}
	}

	// 再現手順
	w("#### 再現手順\n\n")
	if len(f.Reproduction) == 0 {
		w("再現手順はありません。\n\n")
	} else {
		for _, step := range f.Reproduction {
			w("##### 手順 %d: %s\n\n", step.Step, EscapeMarkdownInline(step.Description))
			w("- 認証コンテキスト: %s\n", EscapeMarkdownInline(step.AuthContext))
			w("- 観測結果: %s\n", EscapeMarkdownInline(formatObserved(step.Observed)))
			if step.Note != nil {
				w("- 注記: %s\n", EscapeMarkdownInline(*step.Note))
			}
			w("\n")
			buf.WriteString(MarkdownCodeBlock("sh", step.Curl))
			buf.WriteByte('\n')
		}
	}

	// 修正指針
	w("#### 修正指針\n\n")
	w("##### クラス別テンプレート: %s\n\n", EscapeMarkdownInline(f.Remediation.Template.Title))
	w("%s\n\n", EscapeMarkdownInline(f.Remediation.Template.Summary))
	for _, act := range f.Remediation.Template.Actions {
		w("- %s\n", EscapeMarkdownInline(act))
	}
	if len(f.Remediation.Template.References) > 0 {
		w("\n参照:\n")
		for _, ref := range f.Remediation.Template.References {
			w("- %s: %s\n", EscapeMarkdownInline(ref.ID), EscapeMarkdownInline(ref.URL))
		}
	}
	w("\n")

	w("##### LLM 補足（状態: %s）\n\n", EscapeMarkdownInline(f.Remediation.LLM.Status))
	if f.Remediation.LLM.Status == LLMStatusGenerated && f.Remediation.LLM.Text != nil {
		if f.Remediation.LLM.Disclaimer != nil {
			w("%s\n\n", EscapeMarkdownInline(*f.Remediation.LLM.Disclaimer))
		}
		buf.WriteString(MarkdownCodeBlock("text", *f.Remediation.LLM.Text))
		buf.WriteByte('\n')
	}
}

func formatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func formatOptionalTimestamp(ts *project.Timestamp) string {
	if ts == nil {
		return "-"
	}
	return formatTimestamp(ts.Time())
}

func formatSourceLocation(loc *SourceLocation) string {
	if loc == nil {
		return "-"
	}
	return fmt.Sprintf("%s:%d", loc.File, loc.Line)
}

func formatSeveritySummary(sev Severity) string {
	if sev.CVSS != nil {
		return fmt.Sprintf("%s (CVSS v%s %.1f / %s)", sev.Rating, sev.CVSS.Version, sev.CVSS.BaseScore, sev.CVSS.Vector)
	}
	return fmt.Sprintf("%s (暫定)", sev.Rating)
}

func formatWarningTarget(cw CoverageWarning) string {
	var parts []string
	if cw.File != nil {
		if cw.Line != nil {
			parts = append(parts, fmt.Sprintf("%s:%d", *cw.File, *cw.Line))
		} else {
			parts = append(parts, *cw.File)
		}
	}
	if cw.EndpointID != nil {
		parts = append(parts, *cw.EndpointID)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " / ")
}

func formatObserved(obs ObservedResult) string {
	if obs.Status != nil {
		return fmt.Sprintf("HTTP %d (%d ms)", *obs.Status, obs.DurationMS)
	}
	if obs.Error != nil {
		return fmt.Sprintf("応答なし (%s, %d ms)", *obs.Error, obs.DurationMS)
	}
	return fmt.Sprintf("応答なし (%d ms)", obs.DurationMS)
}

func formatRawHTTPRequest(req *HTTPRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", req.Method, req.URL)
	for _, h := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	if req.Body != nil {
		b.WriteByte('\n')
		writeFormattedBody(&b, req.Body)
	}
	return b.String()
}

func formatRawHTTPResponse(resp *HTTPResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.Status)
	for _, h := range resp.Headers {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	if resp.Body != nil {
		b.WriteByte('\n')
		writeFormattedBody(&b, resp.Body)
	}
	return b.String()
}

func writeFormattedBody(b *strings.Builder, body *Body) {
	if body.OmittedReason != nil {
		fmt.Fprintf(b, "[省略: %s]", *body.OmittedReason)
		return
	}
	if body.Encoding == BodyEncodingBase64 {
		fmt.Fprintf(b, "[encoding: base64]\n%s", body.Content)
	} else {
		b.WriteString(body.Content)
	}
	if body.Truncated {
		b.WriteString("\n[切り詰め済み]")
	}
}
