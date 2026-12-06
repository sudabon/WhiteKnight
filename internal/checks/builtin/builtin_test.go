package builtin_test

import (
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/builtin"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestBuiltinIncludesBOLA(t *testing.T) {
	reg, err := checks.NewRegistry(builtin.All()...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	var found bool
	for _, r := range reg.List() {
		if r.Class != model.ClassBOLA {
			continue
		}
		found = true
		if r.Destructive {
			t.Errorf("bola Destructive = true, want false")
		}
	}
	if !found {
		t.Fatalf("registry classes = %+v, want bola", reg.List())
	}

	// The startup rule validation accepts the built-in rules, and every rule
	// the BOLA Check provides carries the class tag bola.
	providers := static.CollectProviderRules(builtin.All())
	compiled, err := static.CompileBuiltinAndProviders(providers)
	if err != nil {
		t.Fatalf("CompileBuiltinAndProviders: %v", err)
	}
	if len(compiled.CheckIDs) == 0 {
		t.Fatal("no Check rules were compiled")
	}
	for _, p := range providers {
		if p.Class != model.ClassBOLA {
			t.Errorf("provider class = %q, want bola", p.Class)
		}
	}
}
