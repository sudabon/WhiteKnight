package sqli

import (
	"testing"

	"github.com/sudabon/whiteknight/internal/config"
)

func TestPayloadTemplates(t *testing.T) {
	cases := []struct {
		name    string
		role    probeRole
		ctx     injectContext
		dialect string
		delay   int
		want    string
	}{
		{"baseline_string", roleBaseline, contextString, "", 3, ""},
		{"baseline_numeric", roleBaseline, contextNumeric, "", 3, ""},
		{"bool_true_string", roleBoolTrue, contextString, "", 3, "' AND '1'='1"},
		{"bool_false_string", roleBoolFalse, contextString, "", 3, "' AND '1'='2"},
		{"bool_true_numeric", roleBoolTrue, contextNumeric, "", 3, " AND 1=1"},
		{"bool_false_numeric", roleBoolFalse, contextNumeric, "", 3, " AND 1=2"},
		{"delay_pg_string", roleTimeDelay, contextString, config.SQLiDialectPostgreSQL, 3, "' AND (SELECT 1 FROM pg_sleep(3)) IS NOT NULL AND '1'='1"},
		{"delay_pg_numeric", roleTimeDelay, contextNumeric, config.SQLiDialectPostgreSQL, 5, " AND (SELECT 1 FROM pg_sleep(5)) IS NOT NULL"},
		{"delay_mysql_string", roleTimeDelay, contextString, config.SQLiDialectMySQL, 3, "' AND (SELECT SLEEP(3)) IS NOT NULL AND '1'='1"},
		{"delay_mysql_numeric", roleTimeDelay, contextNumeric, config.SQLiDialectMySQL, 7, " AND (SELECT SLEEP(7)) IS NOT NULL"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildFragment(tc.role, tc.ctx, tc.dialect, tc.delay)
			if err != nil {
				t.Fatalf("buildFragment: %v", err)
			}
			if got != tc.want {
				t.Errorf("buildFragment = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPayloadValidatorRejects(t *testing.T) {
	cases := []struct {
		name     string
		fragment string
		role     probeRole
		ctx      injectContext
		dialect  string
		delay    int
		wantKind ViolationKind
	}{
		{
			name:     "semicolon_stacked_query",
			fragment: "'; SELECT 1",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationStatementSeparator,
		},
		{
			name:     "double_dash_comment",
			fragment: "' AND '1'='1' --",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationCommentSyntax,
		},
		{
			name:     "block_comment",
			fragment: "' /*comment*/ AND '1'='1",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationCommentSyntax,
		},
		{
			name:     "hash_comment",
			fragment: "' AND '1'='1' #",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationCommentSyntax,
		},
		{
			name:     "dml_insert",
			fragment: " AND INSERT 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "dml_update",
			fragment: " AND UPDATE 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "dml_delete",
			fragment: " AND DELETE 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "ddl_drop",
			fragment: " AND DROP 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "ddl_create",
			fragment: " AND CREATE 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "ddl_alter",
			fragment: " AND ALTER 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "ddl_truncate",
			fragment: " AND TRUNCATE 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "dcl_grant",
			fragment: " AND GRANT 1",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "union_extraction",
			fragment: "' UNION SELECT 1 AND '1'='1",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "into_outfile",
			fragment: " AND SELECT 1 INTO 2",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "or_tautology",
			fragment: "' OR '1'='1",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationForbiddenKeyword,
		},
		{
			name:     "table_name_reference",
			fragment: " AND (SELECT 1 FROM users) IS NOT NULL",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationTableOrCatalogRef,
		},
		{
			name:     "system_catalog_reference",
			fragment: " AND (SELECT 1 FROM pg_catalog.pg_user) IS NOT NULL",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationTableOrCatalogRef,
		},
		{
			name:     "information_schema_reference",
			fragment: " AND (SELECT 1 FROM information_schema.tables) IS NOT NULL",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationTableOrCatalogRef,
		},
		{
			name:     "multiple_delay_calls",
			fragment: " AND (SELECT 1 FROM pg_sleep(3)) IS NOT NULL AND (SELECT 1 FROM pg_sleep(3)) IS NOT NULL",
			role:     roleTimeDelay,
			ctx:      contextNumeric,
			dialect:  config.SQLiDialectPostgreSQL,
			delay:    3,
			wantKind: ViolationMultipleDelayCalls,
		},
		{
			name:     "delay_non_numeric_arg",
			fragment: " AND (SELECT 1 FROM pg_sleep('3')) IS NOT NULL",
			role:     roleTimeDelay,
			ctx:      contextNumeric,
			dialect:  config.SQLiDialectPostgreSQL,
			delay:    3,
			wantKind: ViolationInvalidDelayArg,
		},
		{
			name:     "delay_wrong_seconds",
			fragment: " AND (SELECT 1 FROM pg_sleep(5)) IS NOT NULL",
			role:     roleTimeDelay,
			ctx:      contextNumeric,
			dialect:  config.SQLiDialectPostgreSQL,
			delay:    3,
			wantKind: ViolationDelayMismatch,
		},
		{
			name:     "delay_in_boolean_probe",
			fragment: " AND (SELECT 1 FROM pg_sleep(3)) IS NOT NULL",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			dialect:  config.SQLiDialectPostgreSQL,
			delay:    3,
			wantKind: ViolationDelayInNonTiming,
		},
		{
			name:     "disallowed_operator",
			fragment: " AND 1>0",
			role:     roleBoolTrue,
			ctx:      contextNumeric,
			delay:    3,
			wantKind: ViolationDisallowedToken,
		},
		{
			name:     "non_alnum_quoted_literal",
			fragment: "' AND 'a b'='a",
			role:     roleBoolTrue,
			ctx:      contextString,
			delay:    3,
			wantKind: ViolationDisallowedToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viol := validateFragment(tc.fragment, tc.role, tc.ctx, tc.dialect, tc.delay)
			if viol == nil {
				t.Fatalf("validateFragment(%q) = nil, want violation %q", tc.fragment, tc.wantKind)
			}
			if viol.Kind != tc.wantKind {
				t.Errorf("violation kind = %q, want %q (detail: %s)", viol.Kind, tc.wantKind, viol.Detail)
			}
		})
	}
}

func TestAllTemplatesPassValidator(t *testing.T) {
	contexts := []injectContext{contextString, contextNumeric}
	dialects := []string{config.SQLiDialectPostgreSQL, config.SQLiDialectMySQL}
	roles := []probeRole{roleBaseline, roleBoolTrue, roleBoolFalse, roleTimeDelay}

	for _, role := range roles {
		for _, ctx := range contexts {
			for _, dialect := range dialects {
				for delay := config.MinSQLiTimeDelaySeconds; delay <= config.MaxSQLiTimeDelaySeconds; delay++ {
					d := ""
					if role == roleTimeDelay {
						d = dialect
					}
					frag, err := buildFragment(role, ctx, d, delay)
					if err != nil {
						t.Fatalf("buildFragment(%s, %s, %s, %d): %v", role, ctx, d, delay, err)
					}
					if viol := validateFragment(frag, role, ctx, d, delay); viol != nil {
						t.Errorf("template (%s, %s, %s, %d) %q failed validation: %v",
							role, ctx, d, delay, frag, viol)
					}
				}
			}
		}
	}
}
