package authctx_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/authctx"
)

func requireAPIError(t *testing.T, err error, wantStatus int, wantCode string) *apierr.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error (%d %s), got nil", wantStatus, wantCode)
	}
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("expected *apierr.Error, got %T: %v", err, err)
	}
	if ae.Status != wantStatus || ae.Code != wantCode {
		t.Fatalf("apierr = (%d %s), want (%d %s): %+v", ae.Status, ae.Code, wantStatus, wantCode, ae)
	}
	return ae
}

func hasDetailField(details []apierr.Detail, field string) bool {
	for _, d := range details {
		if d.Field == field {
			return true
		}
	}
	return false
}

func TestParse_ValidAndErrors(t *testing.T) {
	t.Run("valid_bearer", func(t *testing.T) {
		in, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userA",
			"kind":"bearer",
			"secret":"tok-userA-001",
			"known_object_ids":{"order":["1001","1002"]}
		}`))
		if err != nil {
			t.Fatalf("ParseRegisterRequest: %v", err)
		}
		if in.Name != "userA" || in.Kind != authctx.KindBearer {
			t.Fatalf("parsed = %+v", in)
		}
		if string(in.Secret.Bytes()) != "tok-userA-001" {
			t.Fatalf("secret mismatch")
		}
		if diff := cmp.Diff(map[string][]string{"order": {"1001", "1002"}}, in.KnownObjectIDs); diff != "" {
			t.Fatalf("known_object_ids mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("omitted_known_object_ids_is_empty_map", func(t *testing.T) {
		in, err := authctx.ParseRegisterRequest([]byte(`{"name":"userA","kind":"bearer","secret":"tok-userA-001"}`))
		if err != nil {
			t.Fatalf("ParseRegisterRequest: %v", err)
		}
		if in.KnownObjectIDs == nil || len(in.KnownObjectIDs) != 0 {
			t.Fatalf("known_object_ids = %#v, want empty non-nil map", in.KnownObjectIDs)
		}
	})

	t.Run("bearer_with_header_name_rejected", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userA",
			"kind":"bearer",
			"secret":"tok-userA-001",
			"header_name":"X-API-Key"
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		if !hasDetailField(ae.Details, "header_name") {
			t.Fatalf("details = %+v, want header_name", ae.Details)
		}
	})

	t.Run("unknown_key_rejected_and_all_errors_collected", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"1bad",
			"kind":"bearer",
			"secret":"short",
			"extra":"nope"
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		for _, field := range []string{"extra", "name", "secret"} {
			if !hasDetailField(ae.Details, field) {
				t.Errorf("details = %+v, missing field %q", ae.Details, field)
			}
		}
	})

	t.Run("login_flow_returns_unsupported_auth_kind", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userC",
			"kind":"login_flow",
			"secret":"password-123"
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeUnsupportedAuthKind)
		if !hasDetailField(ae.Details, "kind") {
			t.Fatalf("details = %+v, want kind", ae.Details)
		}
	})

	t.Run("undefined_kind_returns_invalid_request", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userC",
			"kind":"basic",
			"secret":"password-123"
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		if !hasDetailField(ae.Details, "kind") {
			t.Fatalf("details = %+v, want kind", ae.Details)
		}
	})

	t.Run("secret_numeric_error_does_not_leak_input", func(t *testing.T) {
		const secretNum = "9876543210987654321"
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userA",
			"kind":"bearer",
			"secret":` + secretNum + `
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		if !hasDetailField(ae.Details, "secret") {
			t.Fatalf("details = %+v, want secret", ae.Details)
		}
		if strings.Contains(ae.Error(), secretNum) {
			t.Fatalf("error message leaked secret: %s", ae.Error())
		}
		for _, d := range ae.Details {
			if strings.Contains(d.Reason, secretNum) {
				t.Fatalf("detail reason leaked secret: %+v", d)
			}
		}
	})

	t.Run("invalid_json_and_oversize_body", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`not-json`))
		_ = requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)

		oversize := make([]byte, authctx.MaxRequestBytes+1)
		for i := range oversize {
			oversize[i] = 'a'
		}
		_, err = authctx.ParseRegisterRequest(oversize)
		_ = requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
	})
}

func TestValidate_Name(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"simple", "userA", false},
		{"with_dash_underscore", "svc_admin-01", false},
		{"single_letter", "a", false},
		{"max_64", "a" + strings.Repeat("b", 63), false},
		{"too_long_65", "a" + strings.Repeat("b", 64), true},
		{"reserved_lower", "anonymous", true},
		{"reserved_mixed", "Anonymous", true},
		{"reserved_upper", "ANONYMOUS", true},
		{"space_in_name", "user A", true},
		{"leading_digit", "1user", true},
		{"leading_underscore", "_user", true},
		{"empty", "", true},
		{"non_ascii", "userあ", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := authctx.ValidateName(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateName(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestValidate_Secret(t *testing.T) {
	tests := []struct {
		name    string
		kind    authctx.Kind
		secret  string
		wantErr bool
	}{
		{"bearer_valid_target_token", authctx.KindBearer, "wk-target-token-userA", false},
		{"bearer_min_8", authctx.KindBearer, "12345678", false},
		{"bearer_max_4096", authctx.KindBearer, strings.Repeat("a", 4096), false},
		{"bearer_too_short_7", authctx.KindBearer, "1234567", true},
		{"bearer_too_long_4097", authctx.KindBearer, strings.Repeat("a", 4097), true},
		{"bearer_crlf_injection", authctx.KindBearer, "tok-001\r\nX-Injected: 1", true},
		{"bearer_space_rejected", authctx.KindBearer, "tok 0001", true},
		{"bearer_del_rejected", authctx.KindBearer, "tok-000\x7f", true},
		{"cookie_valid", authctx.KindCookie, "sess-userB-0001", false},
		{"cookie_semicolon_rejected", authctx.KindCookie, "sess;admin=1", true},
		{"cookie_comma_rejected", authctx.KindCookie, "sess,0001", true},
		{"cookie_quote_rejected", authctx.KindCookie, `sess"0001`, true},
		{"cookie_backslash_rejected", authctx.KindCookie, `sess\0001`, true},
		{"cookie_space_rejected", authctx.KindCookie, "sess 0001", true},
		{"cookie_crlf_rejected", authctx.KindCookie, "sess-001\r\nX: 1", true},
		{"apikey_valid", authctx.KindAPIKey, "key-svc-0001", false},
		{"apikey_inner_space_allowed", authctx.KindAPIKey, "ApiKey abc-12345", false},
		{"apikey_leading_space_rejected", authctx.KindAPIKey, " key-svc-0001", true},
		{"apikey_trailing_space_rejected", authctx.KindAPIKey, "key-svc-0001 ", true},
		{"apikey_tab_rejected", authctx.KindAPIKey, "key-svc\t0001", true},
		{"apikey_crlf_rejected", authctx.KindAPIKey, "key-001\r\nX: 1", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := authctx.ValidateSecret(tc.kind, tc.secret)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateSecret(%s) err = %v, wantErr = %v", tc.kind, err, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("ValidateSecret error leaked input: %q", err.Error())
			}
		})
	}
}

func TestValidate_HeaderName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid_x_api_key", "X-API-Key", false},
		{"valid_authorization", "Authorization", false},
		{"valid_tchar", "X-Custom_Key.1", false},
		{"empty", "", true},
		{"too_long_65", strings.Repeat("a", 65), true},
		{"space_invalid_tchar", "X-API Key", true},
		{"colon_invalid_tchar", "X-API:Key", true},
		{"forbidden_Host", "Host", true},
		{"forbidden_host_lower", "host", true},
		{"forbidden_proxy_authorization", "proxy-authorization", true},
		{"forbidden_cookie", "Cookie", true},
		{"forbidden_content_length", "Content-Length", true},
		{"forbidden_content_type", "Content-Type", true},
		{"forbidden_transfer_encoding", "Transfer-Encoding", true},
		{"forbidden_connection", "Connection", true},
		{"forbidden_keep_alive", "Keep-Alive", true},
		{"forbidden_proxy_connection", "Proxy-Connection", true},
		{"forbidden_te", "TE", true},
		{"forbidden_trailer", "Trailer", true},
		{"forbidden_upgrade", "Upgrade", true},
		{"forbidden_expect", "Expect", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := authctx.ValidateHeaderName(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateHeaderName(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestValidate_CookieName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid_sid", "sid", false},
		{"valid_max_64", strings.Repeat("c", 64), false},
		{"empty", "", true},
		{"too_long_65", strings.Repeat("c", 65), true},
		{"equals_invalid", "a=b", true},
		{"semicolon_invalid", "a;b", true},
		{"space_invalid", "a b", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := authctx.ValidateCookieName(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateCookieName(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestValidate_KnownObjectIDs(t *testing.T) {
	t.Run("numeric_element_reports_exact_path", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userB",
			"kind":"bearer",
			"secret":"tok-userB-001",
			"known_object_ids":{"order":[2001]}
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		if !hasDetailField(ae.Details, "known_object_ids.order[0]") {
			t.Fatalf("details = %+v, want known_object_ids.order[0]", ae.Details)
		}
	})

	t.Run("uppercase_type_key_rejected", func(t *testing.T) {
		_, err := authctx.ParseRegisterRequest([]byte(`{
			"name":"userB",
			"kind":"bearer",
			"secret":"tok-userB-001",
			"known_object_ids":{"Orders":["1"]}
		}`))
		ae := requireAPIError(t, err, http.StatusUnprocessableEntity, apierr.CodeInvalidRequest)
		if !hasDetailField(ae.Details, "known_object_ids.Orders") {
			t.Fatalf("details = %+v, want known_object_ids.Orders", ae.Details)
		}
	})

	t.Run("33_keys_rejected", func(t *testing.T) {
		m := make(map[string][]string, 33)
		for i := range 33 {
			m[fmt.Sprintf("obj_%02d", i)] = []string{"1"}
		}
		_, details := authctx.ValidateKnownObjectIDs(m)
		if !hasDetailField(details, "known_object_ids") {
			t.Fatalf("details = %+v, want known_object_ids", details)
		}
	})

	t.Run("101_elements_rejected", func(t *testing.T) {
		ids := make([]string, 101)
		for i := range 101 {
			ids[i] = fmt.Sprintf("id-%d", i)
		}
		_, details := authctx.ValidateKnownObjectIDs(map[string][]string{"order": ids})
		if !hasDetailField(details, "known_object_ids.order") {
			t.Fatalf("details = %+v, want known_object_ids.order", details)
		}
	})

	t.Run("empty_array_rejected", func(t *testing.T) {
		_, details := authctx.ValidateKnownObjectIDs(map[string][]string{"order": {}})
		if !hasDetailField(details, "known_object_ids.order") {
			t.Fatalf("details = %+v, want known_object_ids.order", details)
		}
	})

	t.Run("duplicate_element_rejected", func(t *testing.T) {
		_, details := authctx.ValidateKnownObjectIDs(map[string][]string{"order": {"2001", "2001"}})
		if !hasDetailField(details, "known_object_ids.order[1]") {
			t.Fatalf("details = %+v, want known_object_ids.order[1]", details)
		}
	})

	t.Run("control_char_and_too_long_element_rejected", func(t *testing.T) {
		_, details := authctx.ValidateKnownObjectIDs(map[string][]string{
			"order": {"ok", "bad\nline", strings.Repeat("x", 129)},
		})
		if !hasDetailField(details, "known_object_ids.order[1]") {
			t.Errorf("details = %+v, want known_object_ids.order[1]", details)
		}
		if !hasDetailField(details, "known_object_ids.order[2]") {
			t.Errorf("details = %+v, want known_object_ids.order[2]", details)
		}
	})

	t.Run("preserves_order", func(t *testing.T) {
		got, details := authctx.ValidateKnownObjectIDs(map[string][]string{"order": {"2002", "2001"}})
		if len(details) != 0 {
			t.Fatalf("unexpected details: %+v", details)
		}
		if diff := cmp.Diff(map[string][]string{"order": {"2002", "2001"}}, got); diff != "" {
			t.Fatalf("known_object_ids mismatch (-want +got):\n%s", diff)
		}
	})
}
