package plan_test

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
)

type fakeAuthInfoSource struct {
	// secret is intentionally stored on the fake source to verify it never leaks into TargetEnv or displays.
	secret string
	infos  []authctx.PlanningInfo
}

func (f *fakeAuthInfoSource) PlanningInfo(_ context.Context, _ authctx.DBTX, _ uuid.UUID) ([]authctx.PlanningInfo, error) {
	return f.infos, nil
}

func TestEnvBuilder(t *testing.T) {
	const secretValue = "secret-token-A"

	src := &fakeAuthInfoSource{
		secret: secretValue,
		infos: []authctx.PlanningInfo{
			{
				Info: checks.AuthContextInfo{
					Name:              "userA",
					CredentialHeaders: []string{"Authorization"},
					KnownObjectIDs:    map[string][]string{"order": {"ord-101", "ord-102"}},
				},
				Preview: authctx.Preview(authctx.KindBearer, "userA", "", ""),
			},
		},
	}

	builder := plan.NewEnvBuilder(src)
	baseURL, err := url.Parse("https://api.example.com/v1")
	if err != nil {
		t.Fatalf("parse base url: %v", err)
	}
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"}},
	}

	env, displays, err := builder.Build(context.Background(), nil, uuid.New(), baseURL, m)
	if err != nil {
		t.Fatalf("Build() error: %v", err)
	}

	if _, ok := env.LookupAuthContext("anonymous"); !ok {
		t.Fatalf("expected anonymous auth context to be available")
	}
	userA, ok := env.LookupAuthContext("userA")
	if !ok {
		t.Fatalf("expected userA auth context to be available")
	}
	if len(userA.CredentialHeaders) != 1 || userA.CredentialHeaders[0] != "Authorization" {
		t.Errorf("userA.CredentialHeaders = %v, want [Authorization]", userA.CredentialHeaders)
	}
	if len(userA.KnownObjectIDs["order"]) != 2 || userA.KnownObjectIDs["order"][0] != "ord-101" {
		t.Errorf("userA.KnownObjectIDs = %v, want order:[ord-101 ord-102]", userA.KnownObjectIDs)
	}

	dispA := displays["userA"]
	if len(dispA) != 1 || dispA[0].Name != "Authorization" || dispA[0].Value != "Bearer {{auth:userA}}" {
		t.Errorf("displays[userA] = %+v", dispA)
	}

	// Reflectively walk all fields of env and displays to ensure the secret never appears.
	assertNoStringInValue(t, reflect.ValueOf(env), secretValue, make(map[uintptr]bool))
	assertNoStringInValue(t, reflect.ValueOf(displays), secretValue, make(map[uintptr]bool))
}

func assertNoStringInValue(t *testing.T, v reflect.Value, forbidden string, seen map[uintptr]bool) {
	t.Helper()
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.String:
		if strings.Contains(v.String(), forbidden) {
			t.Fatalf("found forbidden secret %q in value %q", forbidden, v.String())
		}
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		ptr := v.Pointer()
		if seen[ptr] {
			return
		}
		seen[ptr] = true
		assertNoStringInValue(t, v.Elem(), forbidden, seen)
	case reflect.Interface:
		if !v.IsNil() {
			assertNoStringInValue(t, v.Elem(), forbidden, seen)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			assertNoStringInValue(t, v.Field(i), forbidden, seen)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			if strings.Contains(string(v.Bytes()), forbidden) {
				t.Fatalf("found forbidden secret %q in byte slice", forbidden)
			}
			return
		}
		for i := range v.Len() {
			assertNoStringInValue(t, v.Index(i), forbidden, seen)
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			assertNoStringInValue(t, iter.Key(), forbidden, seen)
			assertNoStringInValue(t, iter.Value(), forbidden, seen)
		}
	}
}
