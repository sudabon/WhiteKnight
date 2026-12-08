package normalize

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestErrorString_SingleLine(t *testing.T) {
	for _, tc := range []struct {
		err  *Error
		want string
	}{
		{&Error{Code: CodeInvalidStructure, Message: "a parameter\nmust have\r\nan in", Location: "#/paths/~1orders~1{id}/get/parameters/0"},
			"openapi_invalid_structure: a parameter must have  an in (at #/paths/~1orders~1{id}/get/parameters/0)"},
		{&Error{Code: CodeNoEndpoints, Message: "no operations"}, "openapi_no_endpoints: no operations"},
		{&Error{Code: CodeParseError, Message: "bad\tindent", Location: "line:12"}, "openapi_parse_error: bad indent (at line:12)"},
	} {
		got := tc.err.Error()
		if got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
		if strings.ContainsAny(got, "\r\n") {
			t.Errorf("Error() %q contains a line break", got)
		}
	}

	// Document text in messages is cut to 200 characters.
	long := strings.Repeat("ä", 500) + "\nend"
	e := newError(CodeUnsupportedVersion, "#/openapi", "OpenAPI version %s is not supported", quote(long))
	if strings.ContainsAny(e.Error(), "\r\n") {
		t.Errorf("Error() contains a line break: %q", e.Error())
	}
	if n := utf8.RuneCountInString(fragment(long)); n != maxFragmentChars {
		t.Errorf("fragment length = %d, want %d", n, maxFragmentChars)
	}
	if strings.Contains(e.Message, "end") || utf8.RuneCountInString(e.Message) > maxFragmentChars+len("OpenAPI version  is not supported")+2 {
		t.Errorf("message is not truncated: %d characters", utf8.RuneCountInString(e.Message))
	}

	// A structural error produced by the normalizer is one line with its location.
	doc := doc30("paths:\n  /orders/{id}:\n    get:\n      parameters:\n        - name: \"id\\nx\"\n      responses: {'200': {description: ok}}\n")
	err := mustFail(t, nil, doc, CodeInvalidStructure)
	if s := err.Error(); strings.ContainsAny(s, "\r\n") || !strings.HasPrefix(s, "openapi_invalid_structure: ") ||
		!strings.HasSuffix(s, " (at #/paths/~1orders~1{id}/get/parameters/0)") {
		t.Errorf("Error() = %q", s)
	}
}

func TestIsInputError(t *testing.T) {
	for _, code := range []string{CodeParseError, CodeUnsupportedVersion, CodeInvalidStructure, CodeLimitExceeded, CodeNoEndpoints} {
		err := error(newError(code, "", "x"))
		if !IsInputError(err) {
			t.Errorf("IsInputError(%s) = false", code)
		}
		if !IsInputError(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("IsInputError(wrapped %s) = false", code)
		}
	}
	for _, err := range []error{
		nil,
		context.Canceled,
		fmt.Errorf("normalize: interrupted: %w", context.Canceled),
		interrupted(context.DeadlineExceeded),
		errors.New("openapi_parse_error: not an *Error"),
		&Error{Code: "something_else"},
	} {
		if IsInputError(err) {
			t.Errorf("IsInputError(%v) = true", err)
		}
	}
}
