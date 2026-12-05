package llm

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	decimalPattern  = regexp.MustCompile(`^[+-]?([0-9]+)(?:\.([0-9]+))?$`)
)

// Decimal is an exact decimal number. Its text form is a valid JSON number.
type Decimal struct {
	rat  *big.Rat
	text string
}

// Rat returns a copy of the exact value.
func (d Decimal) Rat() *big.Rat {
	if d.rat == nil {
		return new(big.Rat)
	}
	return new(big.Rat).Set(d.rat)
}

// String returns the canonical decimal text (as written, normalized).
func (d Decimal) String() string {
	if d.text == "" {
		return "0"
	}
	return d.text
}

// PriceEntry is one pricing table entry: a what-if billing label with unit
// prices per 1,000,000 tokens. Name is not matched against the model in use.
type PriceEntry struct {
	Name        string
	Currency    string
	InputPer1M  Decimal
	OutputPer1M Decimal
}

// Pricing is the validated pricing table, in file order.
type Pricing struct {
	Entries []PriceEntry
}

type pricingFile struct {
	Pricing *[]pricingEntryYAML `yaml:"pricing"`
}

type pricingEntryYAML struct {
	Name        string       `yaml:"name"`
	Currency    string       `yaml:"currency"`
	InputPer1M  decimalField `yaml:"input_per_1m"`
	OutputPer1M decimalField `yaml:"output_per_1m"`
}

// decimalField accepts a YAML string or number and keeps its text for exact parsing.
type decimalField struct {
	set     bool
	invalid bool
	text    string
}

func (d *decimalField) UnmarshalYAML(n *yaml.Node) error {
	d.set = true
	if n.Kind != yaml.ScalarNode {
		d.invalid = true
		return nil
	}
	switch n.ShortTag() {
	case "!!str", "!!int", "!!float":
		d.text = strings.TrimSpace(n.Value)
	default:
		d.invalid = true
	}
	return nil
}

// LoadPricing reads the pricing table at path. An empty path yields an empty table.
func LoadPricing(path string) (Pricing, error) {
	if path == "" {
		return Pricing{}, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // path comes from trusted operator config WK_LLM_PRICING_FILE
	if err != nil {
		return Pricing{}, fmt.Errorf("%s: read pricing file: %w", EnvPricingFile, err)
	}
	p, err := ParsePricing(data)
	if err != nil {
		return Pricing{}, fmt.Errorf("%s: %w", EnvPricingFile, err)
	}
	return p, nil
}

// ParsePricing parses and validates pricing table YAML:
//
//	pricing:
//	  - name: commercial-a
//	    currency: USD
//	    input_per_1m: "3.00"
//	    output_per_1m: "15.00"
//
// Unknown fields, duplicate names, currency codes other than three uppercase
// letters, and negative or non-decimal prices are rejected.
func ParsePricing(data []byte) (Pricing, error) {
	var doc pricingFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return Pricing{}, fmt.Errorf("pricing file is not valid YAML: %w", err)
	}
	if doc.Pricing == nil {
		return Pricing{}, errors.New("pricing file must contain a pricing list")
	}

	var errs []error
	seen := make(map[string]struct{}, len(*doc.Pricing))
	entries := make([]PriceEntry, 0, len(*doc.Pricing))
	for i, raw := range *doc.Pricing {
		field := func(name string) string { return fmt.Sprintf("pricing[%d].%s", i, name) }
		entry := PriceEntry{Name: strings.TrimSpace(raw.Name), Currency: strings.TrimSpace(raw.Currency)}

		switch _, dup := seen[entry.Name]; {
		case entry.Name == "":
			errs = append(errs, fmt.Errorf("%s is required", field("name")))
		case dup:
			errs = append(errs, fmt.Errorf("%s %q is duplicated", field("name"), entry.Name))
		default:
			seen[entry.Name] = struct{}{}
		}

		switch {
		case entry.Currency == "":
			errs = append(errs, fmt.Errorf("%s is required", field("currency")))
		case !currencyPattern.MatchString(entry.Currency):
			errs = append(errs, fmt.Errorf("%s must be three uppercase letters", field("currency")))
		}

		var err error
		if entry.InputPer1M, err = parsePrice(raw.InputPer1M); err != nil {
			errs = append(errs, fmt.Errorf("%s %w", field("input_per_1m"), err))
		}
		if entry.OutputPer1M, err = parsePrice(raw.OutputPer1M); err != nil {
			errs = append(errs, fmt.Errorf("%s %w", field("output_per_1m"), err))
		}
		entries = append(entries, entry)
	}
	if len(errs) > 0 {
		return Pricing{}, errors.Join(errs...)
	}
	return Pricing{Entries: entries}, nil
}

func parsePrice(f decimalField) (Decimal, error) {
	if !f.set {
		return Decimal{}, errors.New("is required")
	}
	m := decimalPattern.FindStringSubmatch(f.text)
	if f.invalid || m == nil {
		return Decimal{}, errors.New("must be a decimal number")
	}
	r, ok := new(big.Rat).SetString(f.text)
	if !ok {
		return Decimal{}, errors.New("must be a decimal number")
	}
	if r.Sign() < 0 {
		return Decimal{}, errors.New("must not be negative")
	}
	return Decimal{rat: r, text: r.FloatString(len(m[2]))}, nil
}
