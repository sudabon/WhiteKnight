package report

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/model"
)

const (
	// PurposeRemediation is the LLM metering purpose for report remediation prose.
	PurposeRemediation = "report.remediation"

	defaultLLMBudget          = 180 * time.Second
	defaultLLMMaxOutputTokens = 800
	remediationTemperature    = 0.2
	maxLLMRemediationRunes    = 4000

	llmRemediationDisclaimer = "この補足は LLM により生成された参考情報です。上記のクラス別修正指針とあわせて確認し、最終判断は開発者が行ってください。"
	remediationSystemPrompt  = "あなたはアプリケーションセキュリティの助言者です。与えられた脆弱性クラス・エンドポイント・該当箇所・クラス別修正指針に基づき、開発者向けの具体的な修正補足を日本語のプレーンテキストで600文字以内で作成してください。HTMLタグやMarkdownリンクは使わず、コード例を示す場合は短い擬似コードに限ってください。"
)

var classDisplayNames = map[string]string{
	string(model.ClassBOLA):      "オブジェクトレベルの認可不備 (BOLA)",
	string(model.ClassInjection): "SQL インジェクション",
}

// ClassDisplayName returns the human-readable Japanese name for a vulnerability class.
func ClassDisplayName(class string) string {
	if name, ok := classDisplayNames[class]; ok {
		return name
	}
	return class
}

var classRemediationTemplates = map[string]RemediationTemplate{
	string(model.ClassBOLA): {
		Title:   "オブジェクトレベルの認可チェックをサーバ側で強制する",
		Summary: "オブジェクトを取得・操作するすべてのハンドラで、要求主体とオブジェクトの所有者・テナントの一致をサーバ側で検証してください。",
		Actions: []string{
			"要求されたオブジェクト ID に対して、認証済み主体（所有者・テナント）が操作権限を持つことをサーバ側で必ず検証する。",
			"データアクセス層のクエリ条件に所有者 ID やテナント ID を組み込み、ハンドラごとの認可漏れを防ぐ。",
			"別ユーザ所有のオブジェクトへのアクセスが拒否（403 または 404）される自動テストを追加する。",
		},
		References: []Reference{
			{ID: "CWE-639", URL: "https://cwe.mitre.org/data/definitions/639.html"},
			{ID: "OWASP API Security Top 10 2023 API1", URL: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"},
		},
	},
	string(model.ClassInjection): {
		Title:   "パラメータ化クエリを使用し SQL 文字列連結を廃止する",
		Summary: "入力値をパラメータ化クエリ（プレースホルダ）で渡し、SQL 文の文字列連結をやめてください。",
		Actions: []string{
			"すべての外部入力を SQL 文字列へ連結せず、DB ドライバや ORM のパラメータ化クエリ（プレースホルダ）でバインドする。",
			"列名・テーブル名・ソート順などバインドできない識別子は、厳密な許可リスト（allowlist）で検証する。",
			"DB 接続アカウントに最小権限を適用し、データベースの内部エラー詳細を応答に含めない。",
		},
		References: []Reference{
			{ID: "CWE-89", URL: "https://cwe.mitre.org/data/definitions/89.html"},
		},
	},
}

var genericRemediationTemplate = RemediationTemplate{
	Title:   "一般的なセキュリティ修正指針（クラス別テンプレート未定義）",
	Summary: "この脆弱性クラスにはクラス別テンプレートが未定義のため、汎用指針を表示しています。該当箇所の入力検証・認可制御・安全な API 利用を確認してください。",
	Actions: []string{
		"該当ソース位置およびハンドラで、信頼できない入力の検証と最小権限の原則が守られているか確認する。",
		"再現手順を用いて修正後に問題が解消されたことを確認し、回帰テストを追加する。",
	},
	References: []Reference{},
}

// RemediationTemplateFor returns a deep copy of the deterministic remediation
// template for class, falling back to the generic template when undefined.
func RemediationTemplateFor(class string) RemediationTemplate {
	tmpl, ok := classRemediationTemplates[class]
	if !ok {
		tmpl = genericRemediationTemplate
	}
	return RemediationTemplate{
		Title:      tmpl.Title,
		Summary:    tmpl.Summary,
		Actions:    slices.Clone(tmpl.Actions),
		References: slices.Clone(tmpl.References),
	}
}

// HasRemediationTemplate reports whether class has a dedicated remediation template.
func HasRemediationTemplate(class string) bool {
	_, ok := classRemediationTemplates[class]
	return ok
}

// CheckRemediationTemplates verifies at startup that every Check class registered
// in registry has a remediation template. Missing classes are logged as warnings
// (startup continues because the generic template serves as fallback).
func CheckRemediationTemplates(registry *checks.Registry, logger *slog.Logger) []string {
	if registry == nil {
		return nil
	}
	var missing []string
	for _, reg := range registry.List() {
		cls := string(reg.Class)
		if !HasRemediationTemplate(cls) {
			missing = append(missing, cls)
			if logger != nil {
				logger.Warn("remediation template is not defined for registered check class; falling back to generic guidance",
					"class", cls,
				)
			}
		}
	}
	return missing
}

// remediationPromptInput restricts by type what can ever be sent to the LLM:
// no HTTP exchanges, no response bodies, no reasoning, and no auth contexts.
type remediationPromptInput struct {
	Class      string
	ClassName  string
	EndpointID string
	Source     *SourceLocation
	Handler    *SourceLocation
	Rationale  string
	Template   RemediationTemplate
}

func buildRemediationPromptInput(f Finding) remediationPromptInput {
	return remediationPromptInput{
		Class:      f.Class,
		ClassName:  f.ClassName,
		EndpointID: f.Endpoint.ID,
		Source:     f.Source,
		Handler:    f.Handler,
		Rationale:  f.Rationale,
		Template:   f.Remediation.Template,
	}
}

func formatRemediationUserPrompt(in remediationPromptInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "脆弱性クラス: %s (%s)\n", in.ClassName, in.Class)
	fmt.Fprintf(&b, "対象エンドポイント: %s\n", in.EndpointID)
	if in.Source != nil {
		fmt.Fprintf(&b, "該当ソース位置: %s:%d\n", in.Source.File, in.Source.Line)
	}
	if in.Handler != nil {
		fmt.Fprintf(&b, "ハンドラ位置: %s:%d\n", in.Handler.File, in.Handler.Line)
	}
	if in.Rationale != "" {
		fmt.Fprintf(&b, "候補の根拠: %s\n", in.Rationale)
	}
	fmt.Fprintf(&b, "クラス別修正指針タイトル: %s\n", in.Template.Title)
	fmt.Fprintf(&b, "クラス別修正指針概要: %s\n", in.Template.Summary)
	for _, act := range in.Template.Actions {
		fmt.Fprintf(&b, "- %s\n", act)
	}
	return b.String()
}

// EnrichRemediation calls gw sequentially once per vulnerable finding to attach
// supplemental remediation prose while always keeping the deterministic template.
func EnrichRemediation(
	ctx context.Context,
	gw llm.Gateway,
	projectID uuid.UUID,
	findings []Finding,
	masker *EvidenceMasker,
	cfg config.Report,
) {
	if len(findings) == 0 {
		return
	}
	if gw == nil {
		for i := range findings {
			findings[i].Remediation.LLM = LLMRemediation{Status: LLMStatusDisabled}
		}
		return
	}

	budget := cfg.LLMBudget
	if budget <= 0 {
		budget = defaultLLMBudget
	}
	maxTokens := cfg.LLMMaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = defaultLLMMaxOutputTokens
	}

	budgetCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	temp := remediationTemperature
	for i := range findings {
		if budgetCtx.Err() != nil {
			findings[i].Remediation.LLM = LLMRemediation{Status: LLMStatusSkipped}
			continue
		}

		promptInput := buildRemediationPromptInput(findings[i])
		req := llm.Request{
			ProjectID: projectID,
			Stage:     llm.StageReporting,
			Purpose:   PurposeRemediation,
			Messages: []llm.Message{
				{Role: llm.RoleSystem, Content: remediationSystemPrompt},
				{Role: llm.RoleUser, Content: formatRemediationUserPrompt(promptInput)},
			},
			MaxOutputTokens: maxTokens,
			Temperature:     &temp,
		}

		resp, err := gw.Complete(budgetCtx, req)
		if err != nil {
			if errors.Is(err, llm.ErrUnavailable) {
				findings[i].Remediation.LLM = LLMRemediation{Status: LLMStatusDisabled}
			} else {
				findings[i].Remediation.LLM = LLMRemediation{Status: LLMStatusFailed}
			}
			continue
		}

		cleaned := sanitizeLLMText(resp.Content, masker, maxLLMRemediationRunes)
		disc := llmRemediationDisclaimer
		findings[i].Remediation.LLM = LLMRemediation{
			Status:     LLMStatusGenerated,
			Text:       &cleaned,
			Disclaimer: &disc,
		}
	}
}

func sanitizeLLMText(raw string, masker *EvidenceMasker, maxRunes int) string {
	s := raw
	if masker != nil {
		s = masker.MaskString(s)
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			continue
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}
