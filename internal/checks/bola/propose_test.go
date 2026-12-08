package bola_test

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/model"
)

func proposeModel(flows ...model.DataFlow) *model.CanonicalModel {
	return &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "DELETE /orders/{id}", Method: model.MethodDelete, PathTemplate: "/orders/{id}"},
			{ID: "GET /orders/{id}", Method: model.MethodGet, PathTemplate: "/orders/{id}"},
			{ID: "GET /reports/{year}", Method: model.MethodGet, PathTemplate: "/reports/{year}"},
		},
		Objects: []model.ObjectType{{
			Kind:        "order",
			IDParams:    []model.EndpointParamRef{{EndpointID: "DELETE /orders/{id}", Param: "id"}, {EndpointID: "GET /orders/{id}", Param: "id"}},
			IDField:     "id",
			OwnerFields: []string{"owner"},
		}},
		DataFlows: flows,
	}
}

func flow(endpointID, rule, file string, line int, kind, name string) model.DataFlow {
	return model.DataFlow{
		Class:      model.ClassBOLA,
		RuleID:     rule,
		EndpointID: endpointID,
		Sink:       model.SourceLocation{File: file, Line: line},
		SinkKind:   "db_fetch",
		Source:     model.DataFlowSource{Kind: kind, Name: name},
	}
}

func TestPropose(t *testing.T) {
	type want struct {
		endpoint  string
		sink      string
		ruleIDs   []string
		rationale []string
	}
	tests := []struct {
		name  string
		flows []model.DataFlow
		want  []want
	}{
		{
			name:  "典型的な候補",
			flows: []model.DataFlow{flow("GET /orders/{id}", "R1", "main.go", 57, model.SourceKindPath, "id")},
			want: []want{{
				endpoint: "GET /orders/{id}", sink: "main.go:57", ruleIDs: []string{"R1"},
				rationale: []string{"`id`", "`order`", "`main.go:57`", "R1", "owner", "所有者/テナント一致チェックが見当たらない"},
			}},
		},
		{
			name: "同一地点の複数ルールを1件にまとめる",
			flows: []model.DataFlow{
				flow("GET /orders/{id}", "R2", "main.go", 57, model.SourceKindPath, "id"),
				flow("GET /orders/{id}", "R1", "main.go", 57, model.SourceKindPath, "id"),
			},
			want: []want{{
				endpoint: "GET /orders/{id}", sink: "main.go:57", ruleIDs: []string{"R1", "R2"},
				rationale: []string{"根拠ルール: R1, R2"},
			}},
		},
		{
			name:  "ID でないパスパラメータは候補にしない",
			flows: []model.DataFlow{flow("GET /reports/{year}", "R1", "main.go", 80, model.SourceKindPath, "year")},
		},
		{
			name: "帰属しない DataFlow や入力元不明は候補にしない",
			flows: []model.DataFlow{
				flow("", "R1", "main.go", 57, model.SourceKindPath, "id"),
				flow("GET /orders/{id}", "R1", "main.go", 57, model.SourceKindUnknown, ""),
			},
		},
		{
			name: "他クラスとクエリ由来は候補にしない",
			flows: []model.DataFlow{
				{Class: model.ClassInjection, RuleID: "S1", EndpointID: "GET /orders/{id}", Sink: model.SourceLocation{File: "main.go", Line: 57}, Source: model.DataFlowSource{Kind: model.SourceKindPath, Name: "id"}},
				flow("GET /orders/{id}", "R1", "main.go", 57, model.SourceKindQuery, "id"),
			},
		},
		{
			name:  "書き込み系メソッドでも候補にする",
			flows: []model.DataFlow{flow("DELETE /orders/{id}", "R1", "main.go", 90, model.SourceKindPath, "id")},
			want:  []want{{endpoint: "DELETE /orders/{id}", sink: "main.go:90", ruleIDs: []string{"R1"}, rationale: []string{"`order`"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := proposeModel(tt.flows...)
			got, err := checks.RunPropose(t.Context(), bola.New(), m)
			if err != nil {
				t.Fatalf("RunPropose: %v", err)
			}
			again, err := checks.RunPropose(t.Context(), bola.New(), m)
			if err != nil || !reflect.DeepEqual(got, again) {
				t.Fatalf("Propose is not deterministic: %+v / %+v (%v)", got, again, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("candidates = %+v, want %d", got, len(tt.want))
			}
			for i, w := range tt.want {
				c := got[i]
				sink := c.SourceRef.File + ":" + strconv.Itoa(c.SourceRef.Line)
				if c.Class != model.ClassBOLA || c.Endpoint.ID != w.endpoint || sink != w.sink ||
					c.Discriminator != "id" || c.Tentative != model.SeverityHigh || !reflect.DeepEqual(c.RuleIDs, w.ruleIDs) {
					t.Errorf("candidate = %+v, want %s at %s, discriminator id, high, rules %v", c, w.endpoint, w.sink, w.ruleIDs)
				}
				for _, part := range w.rationale {
					if !strings.Contains(c.Rationale, part) {
						t.Errorf("rationale %q does not contain %q", c.Rationale, part)
					}
				}
			}
		})
	}
}

// TestProposeRationaleTemplate pins the fixed rationale text.
func TestProposeRationaleTemplate(t *testing.T) {
	m := proposeModel(flow("GET /orders/{id}", "wk-bola-go-database-sql", "main.go", 57, model.SourceKindPath, "id"))
	m.Objects[0].TenantFields = []string{"tenant_id"}
	got, err := bola.New().Propose(t.Context(), m)
	if err != nil || len(got) != 1 {
		t.Fatalf("Propose = %+v, %v", got, err)
	}
	want := "パスパラメータ `id`（オブジェクト種別 `order` の ID）が `main.go:57` の DB 取得に渡っているが、" +
		"同一ハンドラ内に所有者/テナント一致チェックが見当たらない。根拠ルール: wk-bola-go-database-sql。" +
		"推定所有者項目: owner。推定テナント項目: tenant_id"
	if got[0].Rationale != want {
		t.Errorf("rationale = %q\nwant        %q", got[0].Rationale, want)
	}
}
