package llm_test

import (
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/llm"
)

func TestEstimateTokens(t *testing.T) {
	texts := []struct {
		name string
		text string
		want int64
	}{
		{"empty", "", 0},
		{"one ASCII byte", "a", 1},
		{"four ASCII bytes", "abcd", 1},
		{"five ASCII bytes", "abcde", 2},
		{"ASCII sentence", "hello world", 3},
		{"Japanese", "こんにちは", 5},
		{"mixed", "abc日本語", 4},
		{"mixed with spaces", "SQL インジェクション test", 11}, // 9 ASCII bytes -> 3, plus 8 runes
		{"long ASCII", strings.Repeat("x", 4000), 1000},
	}
	for _, tc := range texts {
		if got := llm.EstimateText(tc.text); got != tc.want {
			t.Errorf("EstimateText(%s) = %d, want %d", tc.name, got, tc.want)
		}
		if a, b := llm.EstimateText(tc.text), llm.EstimateText(tc.text); a != b {
			t.Errorf("EstimateText(%s) not deterministic: %d vs %d", tc.name, a, b)
		}
	}

	msgs := []llm.Message{{Role: llm.RoleSystem, Content: "hello world"}, {Role: llm.RoleUser, Content: "こんにちは"}}
	if got := llm.EstimateInput(msgs); got != (3+4)+(5+4)+3 {
		t.Errorf("EstimateInput = %d, want 19 (per message +4, per request +3)", got)
	}
	if got := llm.EstimateInput([]llm.Message{{Role: llm.RoleUser}}); got != 7 {
		t.Errorf("EstimateInput(empty message) = %d, want 7", got)
	}
	if a, b := llm.EstimateInput(msgs), llm.EstimateInput(msgs); a != b {
		t.Errorf("EstimateInput not deterministic: %d vs %d", a, b)
	}
}

func TestEstimateTokens_ResolveUsage(t *testing.T) {
	in, out := int64(120), int64(30)
	estIn := func() int64 { return 50 }
	estOut := func() int64 { return 9 }

	cases := []struct {
		name               string
		prompt, completion *int64
		want               llm.Usage
	}{
		{"both reported", &in, &out, llm.Usage{InputTokens: 120, OutputTokens: 30, Source: llm.TokenSourceReported}},
		{"prompt only", &in, nil, llm.Usage{InputTokens: 120, OutputTokens: 9, Source: llm.TokenSourceEstimated}},
		{"completion only", nil, &out, llm.Usage{InputTokens: 50, OutputTokens: 30, Source: llm.TokenSourceEstimated}},
		{"none", nil, nil, llm.Usage{InputTokens: 50, OutputTokens: 9, Source: llm.TokenSourceEstimated}},
	}
	for _, tc := range cases {
		if got := llm.ResolveUsage(tc.prompt, tc.completion, estIn, estOut); got != tc.want {
			t.Errorf("%s: ResolveUsage = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
