package checks

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/sudabon/whiteknight/internal/model"
)

// Registration records the metadata captured when a Check was registered.
type Registration struct {
	Class       model.VulnClass
	Destructive bool
	Check       Check
}

// Registry is the immutable set of Checks registered at startup.
type Registry struct {
	entries []Registration
	byClass map[model.VulnClass]Check
}

// NewRegistry validates the class identifiers and snapshots registration metadata.
func NewRegistry(cs ...Check) (*Registry, error) {
	reg := &Registry{
		entries: make([]Registration, 0, len(cs)),
		byClass: make(map[model.VulnClass]Check, len(cs)),
	}
	for _, check := range cs {
		if check == nil {
			return nil, errors.New("cannot register a nil Check")
		}
		class := check.Class()
		if !class.Valid() {
			return nil, fmt.Errorf("invalid Check class %q", class)
		}
		if _, exists := reg.byClass[class]; exists {
			return nil, fmt.Errorf("duplicate Check class %q", class)
		}
		reg.byClass[class] = check
		reg.entries = append(reg.entries, Registration{Class: class, Destructive: check.Destructive(), Check: check})
	}
	slices.SortFunc(reg.entries, func(a, b Registration) int { return cmp.Compare(a.Class, b.Class) })
	return reg, nil
}

// List returns a copy of the registrations in class order.
func (r *Registry) List() []Registration { return slices.Clone(r.entries) }

// Get returns the original Check for class, if registered.
func (r *Registry) Get(class model.VulnClass) (Check, bool) {
	check, ok := r.byClass[class]
	return check, ok
}
