package normalize

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

const testProjectID = "6f1c8e1e-6a52-4c5e-9d3c-0a7f2b9d4e11"

// doc30 and doc31 prefix a document body with a version and info block.
func doc30(body string) string {
	return "openapi: 3.0.3\ninfo: {title: test, version: '1'}\n" + body
}

func doc31(body string) string {
	return "openapi: 3.1.0\ninfo: {title: test, version: '1'}\n" + body
}

func mustNormalize(t *testing.T, doc string) *model.CanonicalModel {
	t.Helper()
	m, err := (&Normalizer{}).Normalize(context.Background(), testProjectID, []byte(doc))
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if m == nil {
		t.Fatal("Normalize returned no model")
	}
	return m
}

// mustFail normalizes doc with n, expects an *Error with code and no model,
// and returns a copy of the error.
func mustFail(t *testing.T, n *Normalizer, doc, code string) Error {
	t.Helper()
	if n == nil {
		n = &Normalizer{}
	}
	m, err := n.Normalize(context.Background(), testProjectID, []byte(doc))
	if m != nil {
		t.Fatalf("Normalize returned a model with error %v", err)
	}
	e, ok := errors.AsType[*Error](err)
	if !ok {
		t.Fatalf("Normalize error = %v (%T), want *Error %s", err, err, code)
	}
	if e.Code != code {
		t.Fatalf("Normalize error = %v, want code %s", e, code)
	}
	if !IsInputError(err) {
		t.Errorf("IsInputError(%v) = false", err)
	}
	return *e
}

func mustEndpoint(t *testing.T, m *model.CanonicalModel, id string) *model.Endpoint {
	t.Helper()
	ep, ok := m.EndpointByID(id)
	if !ok {
		t.Fatalf("endpoint %q not found in %v", id, endpointIDs(m))
	}
	return ep
}

func endpointIDs(m *model.CanonicalModel) []string {
	var ids []string
	for _, ep := range m.Endpoints {
		ids = append(ids, ep.ID)
	}
	return ids
}

func mustParam(t *testing.T, ep *model.Endpoint, name, in string) model.Param {
	t.Helper()
	for _, p := range ep.Params {
		if p.Name == name && p.In == in {
			return p
		}
	}
	t.Fatalf("%s has no %s parameter %q: %+v", ep.ID, in, name, ep.Params)
	return model.Param{}
}

// warningsWith returns the warnings with code whose location has the prefix.
func warningsWith(m *model.CanonicalModel, code, locationPrefix string) []model.Warning {
	var out []model.Warning
	for _, w := range m.Warnings {
		if w.Code == code && strings.HasPrefix(w.Location, locationPrefix) {
			out = append(out, w)
		}
	}
	return out
}

func mustWarn(t *testing.T, m *model.CanonicalModel, code, location string) model.Warning {
	t.Helper()
	for _, w := range m.Warnings {
		if w.Code == code && w.Location == location {
			return w
		}
	}
	t.Fatalf("no warning %s at %q in %+v", code, location, m.Warnings)
	return model.Warning{}
}

// documentWarnings returns the warnings other than llm_unavailable, which
// every document with an endpoint lacking security gets while the LLM is off.
func documentWarnings(m *model.CanonicalModel) []model.Warning {
	var out []model.Warning
	for _, w := range m.Warnings {
		if w.Code != WarnLLMUnavailable {
			out = append(out, w)
		}
	}
	return out
}

func countWarnings(m *model.CanonicalModel, code string) int {
	return len(warningsWith(m, code, ""))
}

func mustObject(t *testing.T, m *model.CanonicalModel, kind string) model.ObjectType {
	t.Helper()
	for _, o := range m.Objects {
		if o.Kind == kind {
			return o
		}
	}
	t.Fatalf("object %q not found in %+v", kind, m.Objects)
	return model.ObjectType{}
}
