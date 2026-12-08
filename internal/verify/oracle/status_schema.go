package oracle

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// StatusSchema checks whether o's HTTP status matches expected and, when schema
// is provided, whether the JSON body contains any undeclared properties.
func StatusSchema(o Observation, expected []int, schema *model.Schema, cm *model.CanonicalModel) Result {
	if o.Missing {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "response is missing",
			Details:   map[string]any{"reason": "missing_response"},
		}
	}

	sortedExpected := slices.Clone(expected)
	slices.Sort(sortedExpected)
	sortedExpected = slices.Compact(sortedExpected)

	if !slices.Contains(sortedExpected, o.Status) {
		if Classify(o) == Status2xx {
			return Result{
				Outcome:   OutcomeSignal,
				Reasoning: fmt.Sprintf("unexpected 2xx status %d (expected %s)", o.Status, formatIntSet(sortedExpected)),
				Details:   map[string]any{"unexpected_status": o.Status, "expected": sortedExpected},
			}
		}
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("status %d is outside expected %s and is not 2xx", o.Status, formatIntSet(sortedExpected)),
			Details:   map[string]any{"status": o.Status, "expected": sortedExpected},
		}
	}

	if schema == nil {
		return Result{
			Outcome:   OutcomeNoSignal,
			Reasoning: fmt.Sprintf("status %d matched expected %s", o.Status, formatIntSet(sortedExpected)),
			Details:   map[string]any{"status": o.Status},
		}
	}

	if o.Truncated {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "response body truncated; cannot verify against schema",
			Details:   map[string]any{"reason": "response_body_truncated"},
		}
	}

	val, ok := parseJSON(o.Body)
	if !ok {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "response body is not valid JSON for schema comparison",
			Details:   map[string]any{"reason": "invalid_json"},
		}
	}

	undeclared, unresolved := checkSchemaValue(val, schema, cm, "")
	if len(undeclared) > 0 {
		slices.Sort(undeclared)
		undeclared = slices.Compact(undeclared)
		return Result{
			Outcome:   OutcomeSignal,
			Reasoning: fmt.Sprintf("response contains undeclared properties: %s", strings.Join(undeclared, ", ")),
			Details:   map[string]any{"status": o.Status, "undeclared_properties": undeclared},
		}
	}
	if unresolved != "" {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("cannot traverse response schema: %s", unresolved),
			Details:   map[string]any{"status": o.Status, "reason": unresolved},
		}
	}

	return Result{
		Outcome:   OutcomeNoSignal,
		Reasoning: fmt.Sprintf("status %d and response properties matched schema", o.Status),
		Details:   map[string]any{"status": o.Status},
	}
}

func checkSchemaValue(val any, s *model.Schema, cm *model.CanonicalModel, path string) ([]string, string) {
	if s == nil {
		return nil, "nil schema"
	}
	if s.Unresolved {
		return nil, fmt.Sprintf("unresolved schema reference %q", s.UnresolvedRef)
	}
	if s.Ref != "" {
		resolved := cm.ResolveSchema(s)
		if resolved == nil {
			return nil, fmt.Sprintf("unresolved schema reference %q", s.Ref)
		}
		s = resolved
	}
	if s.Unresolved {
		return nil, fmt.Sprintf("unresolved schema reference %q", s.UnresolvedRef)
	}

	if len(s.OneOf) > 0 || len(s.AnyOf) > 0 {
		branches := s.OneOf
		if len(branches) == 0 {
			branches = s.AnyOf
		}
		var (
			bestUndeclared []string
			hasResolved    bool
			firstErr       string
		)
		for _, br := range branches {
			u, errStr := checkSchemaValue(val, br, cm, path)
			if errStr != "" {
				if firstErr == "" {
					firstErr = errStr
				}
				continue
			}
			if len(u) == 0 {
				return nil, ""
			}
			if !hasResolved || len(u) < len(bestUndeclared) {
				hasResolved = true
				bestUndeclared = u
			}
		}
		if hasResolved {
			return bestUndeclared, ""
		}
		return nil, firstErr
	}

	if val == nil {
		return nil, ""
	}

	switch x := val.(type) {
	case map[string]any:
		if s.Type == model.TypeUnknown {
			return nil, "unknown schema type"
		}
		if len(s.Properties) == 0 {
			if len(x) == 0 {
				return nil, ""
			}
			return nil, "object schema has no declared properties"
		}
		declared := make(map[string]*model.Schema, len(s.Properties))
		for _, p := range s.Properties {
			declared[p.Name] = p.Schema
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		var (
			undeclared []string
			unresolved string
		)
		for _, k := range keys {
			childPath := path + "/" + escapePointerToken(k)
			propSchema, ok := declared[k]
			if !ok {
				undeclared = append(undeclared, childPath)
				continue
			}
			if propSchema != nil {
				u, errStr := checkSchemaValue(x[k], propSchema, cm, childPath)
				undeclared = append(undeclared, u...)
				if unresolved == "" && errStr != "" {
					unresolved = errStr
				}
			}
		}
		return undeclared, unresolved

	case []any:
		if s.Items == nil {
			if len(x) == 0 {
				return nil, ""
			}
			return nil, "array schema has no items definition"
		}
		var (
			undeclared []string
			unresolved string
		)
		for i, elem := range x {
			childPath := path + "/" + strconv.Itoa(i)
			u, errStr := checkSchemaValue(elem, s.Items, cm, childPath)
			undeclared = append(undeclared, u...)
			if unresolved == "" && errStr != "" {
				unresolved = errStr
			}
		}
		return undeclared, unresolved

	default:
		return nil, ""
	}
}

func escapePointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func formatIntSet(vals []int) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(v)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
