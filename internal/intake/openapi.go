package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

var openAPIVersion = regexp.MustCompile(`^3\.[0-9]+(\.[0-9]+)?$`)

func checkOpenAPI(ctx context.Context, data []byte) (format, version string, err error) {
	invalid := &Error{Code: "openapi_invalid", Message: "openapi_yaml must contain a single UTF-8 YAML or JSON mapping with an OpenAPI 3.x version"}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	if !utf8.Valid(data) {
		return "", "", invalid
	}
	reader := contextReader{ctx, bytes.NewReader(data)}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte{'{'}) {
		format, version = "json", jsonVersion(reader)
	} else {
		format, version = "yaml", yamlVersion(reader)
	}
	if !openAPIVersion.MatchString(version) {
		return "", "", invalid
	}
	return format, version, nil
}

func jsonVersion(r io.Reader) string {
	dec := json.NewDecoder(r)
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil {
		return ""
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ""
	}
	var version string
	if err := json.Unmarshal(fields["openapi"], &version); err != nil {
		return ""
	}
	return version
}

func yamlVersion(r io.Reader) string {
	dec := yaml.NewDecoder(r)
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil || len(doc.Content) != 1 {
		return ""
	}
	root := doc.Content[0]
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) || root.Kind != yaml.MappingNode {
		return ""
	}
	// Parsing Nodes retains aliases as references without expanding them.
	var version string
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		if key.Kind == yaml.ScalarNode && key.Value == "openapi" {
			if version != "" || value.Kind != yaml.ScalarNode {
				return ""
			}
			version = value.Value
			if version == "" {
				return ""
			}
		}
	}
	return version
}
