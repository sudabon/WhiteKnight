package llm

import "unicode/utf8"

// Token estimation used when the LLM does not report usage. It is deterministic
// and leans towards over-estimation: ASCII text is counted as four bytes per
// token and every non-ASCII rune (for example a Japanese character) as one token.
const (
	perMessageTokens = 4
	perRequestTokens = 3
)

// estimateText returns ceil(ASCII bytes / 4) + non-ASCII runes, at least 1 for
// non-empty text.
func estimateText(s string) int64 {
	if s == "" {
		return 0
	}
	var ascii, other int64
	for _, r := range s {
		if r < utf8.RuneSelf {
			ascii++
		} else {
			other++
		}
	}
	return max((ascii+3)/4+other, 1)
}

// estimateInput estimates the prompt tokens of the masked messages.
func estimateInput(msgs []Message) int64 {
	n := int64(perRequestTokens)
	for _, m := range msgs {
		n += estimateText(m.Content) + perMessageTokens
	}
	return n
}

// resolveUsage takes each reported count when present and estimates the
// missing ones; any estimate marks the whole usage as estimated.
func resolveUsage(promptTokens, completionTokens *int64, estimateIn, estimateOut func() int64) Usage {
	u := Usage{Source: TokenSourceReported}
	if promptTokens != nil {
		u.InputTokens = *promptTokens
	} else {
		u.InputTokens = estimateIn()
		u.Source = TokenSourceEstimated
	}
	if completionTokens != nil {
		u.OutputTokens = *completionTokens
	} else {
		u.OutputTokens = estimateOut()
		u.Source = TokenSourceEstimated
	}
	return u
}
