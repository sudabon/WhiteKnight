package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestVerdict(t *testing.T) {
	for _, tc := range []struct {
		verdict Verdict
		wire    string
	}{
		{VerdictInconclusive, `"inconclusive"`},
		{VerdictNotVulnerable, `"not_vulnerable"`},
		{VerdictVulnerable, `"vulnerable"`},
	} {
		data, err := json.Marshal(tc.verdict)
		if err != nil || string(data) != tc.wire {
			t.Errorf("Marshal verdict %d = %s, %v, want %s", tc.verdict, data, err, tc.wire)
		}
		var got Verdict
		if err := json.Unmarshal([]byte(tc.wire), &got); err != nil || got != tc.verdict {
			t.Errorf("Unmarshal(%s) = %d, %v, want %d", tc.wire, got, err, tc.verdict)
		}
	}
	for _, data := range []string{`"maybe"`, `null`, `1`} {
		got := VerdictNotVulnerable
		if err := json.Unmarshal([]byte(data), &got); err == nil || got != VerdictNotVulnerable {
			t.Errorf("Unmarshal(%s) = %d, %v, want error and original verdict", data, got, err)
		}
	}
	var unset Verdict
	data, err := json.Marshal(unset)
	if err != nil || string(data) != `"inconclusive"` {
		t.Errorf("zero Verdict marshaled as %s, %v, want inconclusive", data, err)
	}
	if _, err := json.Marshal(Verdict(-1)); err == nil {
		t.Error("marshaling an unknown Verdict succeeded")
	}
}

func TestNotPlannableErrorAs(t *testing.T) {
	err := fmt.Errorf("validate: %w", &NotPlannableError{Reason: "required context is unavailable"})
	var got *NotPlannableError
	if !errors.As(err, &got) || got.Reason != "required context is unavailable" {
		t.Errorf("errors.As(%v) matched %v", err, got)
	}
}

func TestDefaultLimits(t *testing.T) {
	want := Limits{MaxPlanRequests: 200, MaxPlanBodyBytes: 64 * 1024, MaxResponseBodyBytes: 1024 * 1024}
	if got := DefaultLimits(); got != want {
		t.Errorf("DefaultLimits() = %+v, want %+v", got, want)
	}
}

func TestTargetEnvAnonymous(t *testing.T) {
	var env TargetEnv
	if got, ok := env.LookupAuthContext("anonymous"); !ok || got.Name != "anonymous" || len(got.CredentialHeaders) != 0 {
		t.Errorf("anonymous resolved to %+v, %t", got, ok)
	}
	if _, ok := env.LookupAuthContext("missing"); ok {
		t.Error("resolved an unknown auth context")
	}
	user := AuthContextInfo{
		Name:              "reader",
		CredentialHeaders: []string{"Authorization"},
		KnownObjectIDs:    map[string][]string{"catalog": {"example"}},
	}
	env.AuthContexts = append(env.AuthContexts, user)
	if got, ok := env.LookupAuthContext(user.Name); !ok || !reflect.DeepEqual(got, user) {
		t.Errorf("registered auth context resolved to %+v, %t", got, ok)
	}
}

func TestTargetEnvFieldSet(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  map[string]string
	}{
		{TargetEnv{}, map[string]string{"BaseURL": "*url.URL", "Model": "*model.CanonicalModel", "AuthContexts": "[]checks.AuthContextInfo"}},
		{AuthContextInfo{}, map[string]string{"Name": "string", "CredentialHeaders": "[]string", "KnownObjectIDs": "map[string][]string"}},
	} {
		typ := reflect.TypeOf(tc.value)
		got := make(map[string]string, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			got[field.Name] = field.Type.String()
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v fields = %v, want %v", typ, got, tc.want)
		}
	}
}
