package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed schema/report-v1.schema.json
var SchemaV1JSON []byte

// RenderJSON renders doc as deterministic, HTML-escaped UTF-8 JSON conforming
// to SchemaV1JSON.
func RenderJSON(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("report: nil document")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("report: encode json: %w", err)
	}
	return buf.Bytes(), nil
}
