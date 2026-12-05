package llm_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/llm"
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadPricing_Valid(t *testing.T) {
	p := writeFile(t, "pricing.yaml", `
pricing:
  - name: commercial-a
    currency: USD
    input_per_1m: "3.00"
    output_per_1m: "15.00"
  - name: commercial-b
    currency: JPY
    input_per_1m: 450
    output_per_1m: 0.5
`)
	pricing, err := llm.LoadPricing(p)
	if err != nil {
		t.Fatalf("LoadPricing: %v", err)
	}
	if len(pricing.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(pricing.Entries))
	}
	a, b := pricing.Entries[0], pricing.Entries[1]
	if a.Name != "commercial-a" || a.Currency != "USD" || a.InputPer1M.String() != "3.00" || a.OutputPer1M.String() != "15.00" {
		t.Errorf("entry a = %+v", a)
	}
	if b.Name != "commercial-b" || b.Currency != "JPY" || b.InputPer1M.String() != "450" || b.OutputPer1M.String() != "0.5" {
		t.Errorf("entry b = %+v", b)
	}
	if a.InputPer1M.Rat().RatString() != "3" || b.OutputPer1M.Rat().RatString() != "1/2" {
		t.Errorf("exact values = %s, %s", a.InputPer1M.Rat().RatString(), b.OutputPer1M.Rat().RatString())
	}
}

func TestLoadPricing_EmptyTable(t *testing.T) {
	pricing, err := llm.LoadPricing("")
	if err != nil || len(pricing.Entries) != 0 {
		t.Fatalf("LoadPricing(\"\") = %+v, %v; want empty table", pricing, err)
	}
	pricing, err = llm.LoadPricing(writeFile(t, "empty-list.yaml", "pricing: []\n"))
	if err != nil || len(pricing.Entries) != 0 {
		t.Fatalf("pricing: [] = %+v, %v; want empty table", pricing, err)
	}
}

func TestLoadPricing_Invalid(t *testing.T) {
	entry := func(name, currency, in, out string) string {
		s := "  - name: " + name + "\n"
		if currency != "" {
			s += "    currency: " + currency + "\n"
		}
		if in != "" {
			s += "    input_per_1m: " + in + "\n"
		}
		if out != "" {
			s += "    output_per_1m: " + out + "\n"
		}
		return s
	}
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"not yaml", "pricing: [\n", "not valid YAML"},
		{"empty file", "", "not valid YAML"},
		{"no pricing key", "other: 1\n", "field other not found"},
		{"missing pricing list", "{}\n", "must contain a pricing list"},
		{"unknown entry field", "pricing:\n" + entry("a", "USD", "1", "2") + "    discount: 3\n", "field discount not found"},
		{"duplicate name", "pricing:\n" + entry("commercial-a", "USD", "1", "2") + entry("commercial-a", "USD", "1", "2"), `pricing[1].name "commercial-a" is duplicated`},
		{"empty name", "pricing:\n" + entry(`""`, "USD", "1", "2"), "pricing[0].name is required"},
		{"negative input", "pricing:\n" + entry("a", "USD", "-1", "2"), "pricing[0].input_per_1m must not be negative"},
		{"negative quoted output", "pricing:\n" + entry("a", "USD", "1", `"-0.5"`), "pricing[0].output_per_1m must not be negative"},
		{"non-numeric", "pricing:\n" + entry("a", "USD", "abc", "2"), "pricing[0].input_per_1m must be a decimal number"},
		{"fraction", "pricing:\n" + entry("a", "USD", `"1/3"`, "2"), "pricing[0].input_per_1m must be a decimal number"},
		{"exponent", "pricing:\n" + entry("a", "USD", "1e3", "2"), "pricing[0].input_per_1m must be a decimal number"},
		{"list price", "pricing:\n" + entry("a", "USD", "[1]", "2"), "pricing[0].input_per_1m must be a decimal number"},
		{"missing input", "pricing:\n" + entry("a", "USD", "", "2"), "pricing[0].input_per_1m is required"},
		{"missing output", "pricing:\n" + entry("a", "USD", "1", ""), "pricing[0].output_per_1m is required"},
		{"missing currency", "pricing:\n" + entry("a", "", "1", "2"), "pricing[0].currency is required"},
		{"lowercase currency", "pricing:\n" + entry("a", "usd", "1", "2"), "pricing[0].currency must be three uppercase letters"},
		{"long currency", "pricing:\n" + entry("a", "USDX", "1", "2"), "pricing[0].currency must be three uppercase letters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := llm.LoadPricing(writeFile(t, "pricing.yaml", tc.content))
			if err == nil {
				t.Fatal("LoadPricing succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), llm.EnvPricingFile) {
				t.Errorf("error = %q, want it to contain %q and %s", err, tc.want, llm.EnvPricingFile)
			}
		})
	}

	t.Run("unreadable file", func(t *testing.T) {
		_, err := llm.LoadPricing(filepath.Join(t.TempDir(), "missing.yaml"))
		if err == nil || !strings.Contains(err.Error(), "read pricing file") {
			t.Fatalf("error = %v, want read failure", err)
		}
	})
}
