// Package conformance holds the answer manifest of the validation targets and
// the tests that keep the targets, their OpenAPI documents, the Compose
// definitions and the manifest consistent. The HTTP conformance tests run with
// the build tag "conformance" against targets published on 127.0.0.1.
package conformance

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// DefaultManifestPath is the manifest location relative to this module.
const DefaultManifestPath = "../manifest.yaml"

// Verdicts and finding classes of the manifest.
const (
	VerdictVulnerable    = "vulnerable"
	VerdictNotVulnerable = "not_vulnerable"
	ClassBOLA            = "bola"
	ClassSQLi            = "injection_sqli"
)

// Manifest is the machine-readable answer of the validation targets.
type Manifest struct {
	Version int      `yaml:"version"`
	Network Network  `yaml:"network"`
	Users   []User   `yaml:"users"`
	Targets []Target `yaml:"targets"`

	// Root is the directory of the manifest file; target paths are below it.
	Root string `yaml:"-"`
}

// Network is the internal Compose network of the targets.
type Network struct {
	Name   string `yaml:"name"`
	Subnet string `yaml:"subnet"`
}

// User is a fixed user with its test-only token and owned order IDs.
type User struct {
	Name   string  `yaml:"name"`
	Role   string  `yaml:"role"`
	Token  string  `yaml:"token"`
	Orders []int64 `yaml:"orders"`
}

// Target is one variant of a validation target.
type Target struct {
	ID         string `yaml:"id"`
	Lang       string `yaml:"lang"`
	Variant    string `yaml:"variant"`
	Framework  string `yaml:"framework"`
	DBAccess   string `yaml:"db_access"`
	OwnerCheck string `yaml:"owner_check"`
	Runnable   bool   `yaml:"runnable"`
	// Dir is the variant directory (the source zip root) relative to the manifest.
	Dir string `yaml:"dir"`
	// Service is the Compose service name; Host is the neutral network alias
	// used in the OpenAPI servers.
	Service            string     `yaml:"service"`
	Host               string     `yaml:"host"`
	Port               int        `yaml:"port"`
	LoopbackPort       int        `yaml:"loopback_port,omitempty"`
	OpenAPI            string     `yaml:"openapi"`
	Endpoints          []Endpoint `yaml:"endpoints"`
	UndocumentedRoutes []Route    `yaml:"undocumented_routes"`
	Expected           []Finding  `yaml:"expected"`
}

// Location is a line of a file relative to the variant directory, with a
// string that line must contain.
type Location struct {
	File   string `yaml:"file"`
	Line   int    `yaml:"line"`
	Anchor string `yaml:"anchor"`
}

// Endpoint is a documented route and its handler.
type Endpoint struct {
	Method  string   `yaml:"method"`
	Path    string   `yaml:"path"`
	Handler Location `yaml:"handler"`
}

// Route is a method and path template.
type Route struct {
	Method string `yaml:"method"`
	Path   string `yaml:"path"`
}

// Finding is an expected verdict; vulnerable findings carry their sink.
type Finding struct {
	Class   string    `yaml:"class"`
	Method  string    `yaml:"method"`
	Path    string    `yaml:"path"`
	Param   string    `yaml:"param"`
	Verdict string    `yaml:"verdict"`
	Sink    *Location `yaml:"sink,omitempty"`
}

// LoadManifest reads and strictly decodes the manifest at path.
func LoadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- The manifest path is chosen by the caller.
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported manifest version %d", path, m.Version)
	}
	if len(m.Users) == 0 {
		return nil, errors.New(path + ": no users")
	}
	m.Root = filepath.Dir(path)
	return &m, nil
}

// User returns the user with the given name.
func (m *Manifest) User(name string) (User, bool) {
	for _, u := range m.Users {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// Owner returns the user owning an order.
func (m *Manifest) Owner(orderID int64) (User, bool) {
	for _, u := range m.Users {
		for _, id := range u.Orders {
			if id == orderID {
				return u, true
			}
		}
	}
	return User{}, false
}

// Runnable returns the targets that run in containers.
func (m *Manifest) Runnable() []Target {
	var out []Target
	for _, t := range m.Targets {
		if t.Runnable {
			out = append(out, t)
		}
	}
	return out
}

// Target returns the target with the given ID.
func (m *Manifest) Target(id string) (Target, bool) {
	for _, t := range m.Targets {
		if t.ID == id {
			return t, true
		}
	}
	return Target{}, false
}

// ExpectedFinding returns the expected finding of a class.
func (t Target) ExpectedFinding(class string) (Finding, bool) {
	for _, f := range t.Expected {
		if f.Class == class {
			return f, true
		}
	}
	return Finding{}, false
}
