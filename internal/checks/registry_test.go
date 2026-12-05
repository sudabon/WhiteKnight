package checks

import (
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

type metadataCheck struct {
	Check
	class       model.VulnClass
	destructive bool
}

func (c *metadataCheck) Class() model.VulnClass { return c.class }
func (c *metadataCheck) Destructive() bool      { return c.destructive }

func TestRegistryListAndGet(t *testing.T) {
	injection := &metadataCheck{class: model.ClassInjection, destructive: true}
	bola := &metadataCheck{class: model.ClassBOLA}
	reg, err := NewRegistry(injection, bola)
	if err != nil {
		t.Fatal(err)
	}
	injection.destructive = false
	list := reg.List()
	if len(list) != 2 || list[0].Class != model.ClassBOLA || list[1].Class != model.ClassInjection {
		t.Fatalf("List() = %+v, want bola followed by injection_sqli", list)
	}
	if list[0].Destructive || !list[1].Destructive {
		t.Errorf("List() = %+v, want registered destructive values", list)
	}
	list[0] = Registration{}
	if got := reg.List()[0].Class; got != model.ClassBOLA {
		t.Errorf("modifying a returned list changed registry: %q", got)
	}
	if got, ok := reg.Get(model.ClassInjection); !ok || got != injection {
		t.Errorf("Get(injection_sqli) = %v, %t, want original Check", got, ok)
	}
	if got, ok := reg.Get("ssrf"); ok || got != nil {
		t.Errorf("Get(ssrf) = %v, %t, want nil, false", got, ok)
	}
}

func TestRegistryRejectsInvalidAndDuplicateClasses(t *testing.T) {
	bola := &metadataCheck{class: model.ClassBOLA}
	if _, err := NewRegistry(bola, bola); err == nil || !strings.Contains(err.Error(), "bola") {
		t.Errorf("duplicate class error = %v, want an error mentioning bola", err)
	}
	for _, class := range []model.VulnClass{"", "SQLi", "bola-check"} {
		if _, err := NewRegistry(&metadataCheck{class: class}); err == nil || !strings.Contains(err.Error(), string(class)) {
			t.Errorf("invalid class %q error = %v", class, err)
		}
	}
}

func TestRegistryEmpty(t *testing.T) {
	reg, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if got := reg.List(); len(got) != 0 {
		t.Errorf("List() = %+v, want empty list", got)
	}
}
