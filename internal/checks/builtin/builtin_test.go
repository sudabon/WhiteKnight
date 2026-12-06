package builtin_test

import (
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/builtin"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestBuiltinIncludesBOLA(t *testing.T) {
	all, err := builtin.All(config.DefaultSQLi())
	if err != nil {
		t.Fatalf("builtin.All: %v", err)
	}
	reg, err := checks.NewRegistry(all...)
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

	// The startup rule validation accepts the built-in rules, and the BOLA Check
	// provides rules tagged with class bola.
	providers := static.CollectProviderRules(all)
	compiled, err := static.CompileBuiltinAndProviders(providers)
	if err != nil {
		t.Fatalf("CompileBuiltinAndProviders: %v", err)
	}
	if len(compiled.CheckIDs) == 0 {
		t.Fatal("no Check rules were compiled")
	}
	var hasBOLAProvider bool
	for _, p := range providers {
		if p.Class == model.ClassBOLA {
			hasBOLAProvider = true
		}
	}
	if !hasBOLAProvider {
		t.Errorf("providers = %+v, want a bola rule provider", providers)
	}
}

func TestBuiltinRegistersSQLi(t *testing.T) {
	all, err := builtin.All(config.DefaultSQLi())
	if err != nil {
		t.Fatalf("builtin.All: %v", err)
	}
	reg, err := checks.NewRegistry(all...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	count := 0
	for _, r := range reg.List() {
		if r.Class != model.ClassInjection {
			continue
		}
		count++
		if r.Destructive {
			t.Errorf("injection_sqli Destructive = true, want false")
		}
	}
	if count != 1 {
		t.Fatalf("injection_sqli count in registry = %d, want 1 (all: %+v)", count, reg.List())
	}
}
