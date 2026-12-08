package normalize

import (
	"testing"
)

const validPaths = "paths:\n  /orders:\n    get:\n      responses:\n        '200':\n          description: ok\n"

func TestParse_IndentationErrorLine(t *testing.T) {
	doc := `openapi: 3.0.3
info:
  title: t
  version: '1'
paths:
  /orders:
    get:
      responses:
        '200':
          description: ok
      summary: list orders
       tags: [orders]
`
	e := mustFail(t, nil, doc, CodeParseError)
	if e.Location != "line:12" {
		t.Errorf("location = %q, want line:12 (%v)", e.Location, e)
	}
}

func TestParse_MultipleDocuments(t *testing.T) {
	e := mustFail(t, nil, doc30(validPaths)+"---\nopenapi: 3.0.3\n", CodeParseError)
	if e.Location != "line:9" {
		t.Errorf("location = %q, want the line of the second document", e.Location)
	}
	// A trailing document marker without content is a single document.
	mustNormalize(t, doc30(validPaths)+"...\n")
}

func TestParse_DuplicateKeys(t *testing.T) {
	e := mustFail(t, nil, doc30(validPaths)+"openapi: 3.0.3\n", CodeParseError)
	if e.Location != "line:9" {
		t.Errorf("location = %q, want line:9 (%v)", e.Location, e)
	}
	// Duplicates in JSON and in nested mappings are rejected too.
	mustFail(t, nil, `{"openapi": "3.0.3", "info": {"title": "a", "title": "b", "version": "1"}, "paths": {}}`, CodeParseError)
}

func TestParse_JSONAndBOM(t *testing.T) {
	json := `{
	"openapi": "3.1.0",
	"info": {"title": "t", "version": "1"},
	"paths": {"/orders": {"get": {"responses": {"200": {"description": "ok"}}}}}
}`
	m := mustNormalize(t, json)
	if m.SpecVersion != "3.1.0" || len(m.Endpoints) != 1 {
		t.Errorf("model = %+v", m)
	}
	bom := mustNormalize(t, "\ufeff"+doc30(validPaths))
	if bom.SpecVersion != "3.0.3" {
		t.Errorf("SpecVersion with BOM = %q", bom.SpecVersion)
	}
	if bom.SourceSHA256 == mustNormalize(t, doc30(validPaths)).SourceSHA256 {
		t.Error("the digest must cover the original bytes, BOM included")
	}
}

func TestParse_Rejected(t *testing.T) {
	for name, doc := range map[string]string{
		"empty":           "",
		"comment only":    "# nothing\n",
		"unclosed flow":   "openapi: 3.0.3\npaths: {/a: [\n",
		"invalid UTF-8":   "openapi: 3.0.3\ninfo: \xff\xfe\n",
		"tab indentation": "openapi: 3.0.3\npaths:\n\t/a: {}\n",
		"complex key":     "openapi: 3.0.3\n? [a, b]\n: c\n",
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, nil, doc, CodeParseError)
		})
	}
	mustFail(t, nil, "- openapi: 3.0.3\n", CodeInvalidStructure)
}
