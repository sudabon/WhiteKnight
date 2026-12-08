package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/mask"
)

const (
	anonymousAuthContext   = "anonymous"
	reproTruncatedBodyNote = "要求本文が切り詰められているため、再現には完全な要求本文が必要です。"
	reproOmittedBodyNote   = "要求本文が省略されているため、再現には完全な要求本文が必要です。"
)

// ShellQuote wraps s in POSIX single quotes, escaping embedded single quotes as '\”.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// PlaceholderFor formats the canonical credential placeholder for an auth context name.
func PlaceholderFor(authContext string) string {
	return fmt.Sprintf("{{auth:%s}}", authContext)
}

// BuildCurlCommand constructs a POSIX-shell-safe curl command for one recorded
// HTTP request using credential placeholders instead of real secrets.
func BuildCurlCommand(req *HTTPRequest, authContext string, authInfo *AuthContextInfoInput, masker *EvidenceMasker) string {
	if req == nil {
		return ""
	}
	if authContext == "" {
		authContext = anonymousAuthContext
	}

	var prefix string
	var bodyArgs []string
	if req.Body != nil && req.Body.OmittedReason == nil {
		switch req.Body.Encoding {
		case BodyEncodingBase64:
			prefix = fmt.Sprintf("printf '%%s' %s | base64 -d | ", ShellQuote(req.Body.Content))
			bodyArgs = []string{"--data-binary", "@-"}
		default:
			bodyArgs = []string{"--data-binary", ShellQuote(req.Body.Content)}
		}
	}

	// Build deterministic headers with credential placeholders.
	credHeaderSet := make(map[string]struct{})
	var credHeaders []Header
	if authContext != anonymousAuthContext && authInfo != nil {
		placeholder := PlaceholderFor(authContext)
		for _, hName := range authInfo.Headers {
			if strings.TrimSpace(hName) == "" {
				continue
			}
			credHeaderSet[strings.ToLower(hName)] = struct{}{}
			credHeaders = append(credHeaders, Header{
				Name:  hName,
				Value: placeholder,
			})
		}
	}

	headers := make([]Header, 0, len(req.Headers)+len(credHeaders))
	for _, h := range req.Headers {
		lower := strings.ToLower(h.Name)
		if authContext == anonymousAuthContext && mask.IsSensitiveName(h.Name) {
			continue
		}
		if _, replaced := credHeaderSet[lower]; replaced {
			continue
		}
		headers = append(headers, h)
	}
	headers = append(headers, credHeaders...)
	slices.SortStableFunc(headers, func(a, b Header) int {
		if c := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	var lines []string
	lines = append(lines, prefix+"curl --globoff --path-as-is --proto '=http,https' --silent --show-error --include")
	if strings.EqualFold(req.Method, "HEAD") {
		lines = append(lines, "  --head")
	} else {
		lines = append(lines, "  --request "+ShellQuote(req.Method))
	}
	for _, h := range headers {
		lines = append(lines, "  --header "+ShellQuote(fmt.Sprintf("%s: %s", h.Name, h.Value)))
	}
	if len(bodyArgs) == 2 {
		if bodyArgs[1] == "@-" {
			lines = append(lines, "  --data-binary @-")
		} else {
			lines = append(lines, "  --data-binary "+bodyArgs[1])
		}
	}
	lines = append(lines, "  "+ShellQuote(req.URL))

	cmd := strings.Join(lines, " \\\n")
	if masker != nil {
		cmd = masker.MaskString(cmd)
	}
	return cmd
}

// BuildReproductionSteps builds ordered reproduction steps from recorded exchanges.
func BuildReproductionSteps(
	exchanges []Exchange,
	planNotes []string,
	authInfos map[string]AuthContextInfoInput,
	masker *EvidenceMasker,
) []ReproductionStep {
	steps := make([]ReproductionStep, 0, len(exchanges))
	stepNum := 0
	for _, ex := range exchanges {
		if ex.Request == nil {
			continue
		}
		stepNum++
		authCtx := ex.AuthContext
		if authCtx == "" {
			authCtx = anonymousAuthContext
		}
		var infoPtr *AuthContextInfoInput
		if info, ok := authInfos[authCtx]; ok {
			infoCopy := info
			infoPtr = &infoCopy
		}

		desc := fmt.Sprintf("%s %s (%s)", ex.Request.Method, ex.Request.URL, authCtx)
		if ex.PlanIndex != nil && *ex.PlanIndex >= 0 && *ex.PlanIndex < len(planNotes) {
			if note := strings.TrimSpace(planNotes[*ex.PlanIndex]); note != "" {
				desc = note
			}
		}
		if masker != nil {
			desc = masker.MaskString(desc)
		}

		var stepNote *string
		if ex.Request.Body != nil {
			if ex.Request.Body.OmittedReason != nil {
				n := reproOmittedBodyNote
				stepNote = &n
			} else if ex.Request.Body.Truncated {
				n := reproTruncatedBodyNote
				stepNote = &n
			}
		}

		obs := ObservedResult{
			DurationMS: ex.DurationMS,
			Error:      cloneStringPtr(ex.Error),
		}
		if ex.Response != nil {
			status := ex.Response.Status
			obs.Status = &status
		}

		steps = append(steps, ReproductionStep{
			Step:        stepNum,
			Description: desc,
			AuthContext: authCtx,
			Curl:        BuildCurlCommand(ex.Request, authCtx, infoPtr, masker),
			Note:        stepNote,
			Observed:    obs,
		})
	}
	return steps
}
