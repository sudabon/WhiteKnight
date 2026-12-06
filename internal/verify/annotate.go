package verify

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
)

const (
	annotatePurpose         = "verify.inconclusive_note"
	annotateMaxOutputTokens = 512
	annotateMaxExchanges    = 10
	annotateMaxBodyPrefix   = 1024
)

const annotateSystemPrompt = `You are assisting a security engineer reviewing an inconclusive dynamic verification result.
Do NOT declare the target vulnerable or not vulnerable, and do NOT change the verdict.
Briefly summarize possible reasons the automated check was inconclusive and list concrete follow-up checks an operator should perform manually.`

// AnnotateInput supplies masked-ready context for an inconclusive finding note.
// It intentionally does not accept or return a Verdict so LLM output can never
// influence a finding's verdict.
type AnnotateInput struct {
	Class      string
	EndpointID string
	ReasonCode string
	Reasoning  string
	Exchanges  []ExchangeRecord
}

// AnnotateInconclusive requests an advisory LLM note for an inconclusive
// finding. Returns nil when LLM is nil/disabled, masking fails, or the LLM
// call fails. Never modifies or returns a verdict.
func AnnotateInconclusive(
	ctx context.Context,
	gw llm.Gateway,
	masker *mask.Masker,
	logger *slog.Logger,
	projectID uuid.UUID,
	in AnnotateInput,
) *LLMNote {
	if gw == nil || masker == nil {
		return nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	pm, err := masker.ForProject(ctx, projectID)
	if err != nil {
		logger.Warn("verify_annotate_mask_failed", "project_id", projectID.String())
		return nil
	}

	userContent := buildAnnotatePrompt(pm, in)
	resp, err := gw.Complete(ctx, llm.Request{
		ProjectID:       projectID,
		Stage:           llm.StageVerifying,
		Purpose:         annotatePurpose,
		MaxOutputTokens: annotateMaxOutputTokens,
		Messages: []llm.Message{
			{Role: llm.RoleSystem, Content: annotateSystemPrompt},
			{Role: llm.RoleUser, Content: userContent},
		},
	})
	if err != nil {
		logger.Warn("verify_annotate_llm_failed",
			"project_id", projectID.String(),
			"kind", string(llm.KindOf(err)),
		)
		return nil
	}

	text := strings.TrimSpace(resp.Content)
	if text == "" {
		return nil
	}
	text = truncateRunes(text, MaxLLMNoteRunes)
	return &LLMNote{
		Origin: "llm",
		Text:   text,
		Model:  resp.ResponseModel,
	}
}

func buildAnnotatePrompt(pm *mask.ProjectMasker, in AnnotateInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Class: %s\n", pm.String(in.Class))
	fmt.Fprintf(&b, "Endpoint: %s\n", pm.String(in.EndpointID))
	if in.ReasonCode != "" {
		fmt.Fprintf(&b, "Reason code: %s\n", pm.String(in.ReasonCode))
	}
	fmt.Fprintf(&b, "Reasoning: %s\n", pm.String(in.Reasoning))

	limit := min(len(in.Exchanges), annotateMaxExchanges)
	if limit > 0 {
		b.WriteString("Exchanges:\n")
		for i := range limit {
			ex := in.Exchanges[i]
			path := maskedURLPath(pm, ex.URL)
			if ex.HasResponse {
				prefix := maskedBodyPrefix(pm, ex.ResponseBody, annotateMaxBodyPrefix)
				fmt.Fprintf(&b, "- #%d %s %s auth=%s status=%d body_prefix=%q\n",
					ex.Seq, ex.Method, path, pm.String(ex.AuthCtx), ex.Status, prefix)
			} else {
				errKind := ErrorKindSendError
				if ex.ErrorKind != nil {
					errKind = *ex.ErrorKind
				}
				fmt.Fprintf(&b, "- #%d %s %s auth=%s error=%s\n",
					ex.Seq, ex.Method, path, pm.String(ex.AuthCtx), errKind)
			}
		}
	}
	return b.String()
}

func maskedURLPath(pm *mask.ProjectMasker, rawURL string) string {
	masked := pm.URL(rawURL)
	u, err := url.Parse(masked)
	if err != nil || u.Path == "" {
		return masked
	}
	return pm.String(u.Path)
}

func maskedBodyPrefix(pm *mask.ProjectMasker, body []byte, maxBytes int) string {
	if len(body) == 0 {
		return ""
	}
	masked := pm.Bytes(body)
	if len(masked) > maxBytes {
		masked = masked[:maxBytes]
		for cut := 1; cut <= utf8.UTFMax-1 && cut <= len(masked); cut++ {
			if utf8.Valid(masked[:len(masked)-cut]) {
				masked = masked[:len(masked)-cut]
				break
			}
		}
	}
	if !utf8.Valid(masked) {
		return "[binary body]"
	}
	return string(masked)
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}
