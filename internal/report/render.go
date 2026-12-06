package report

import "fmt"

// Render renders doc in the requested format.
func Render(doc *Document, format Format) ([]byte, error) {
	switch format {
	case FormatJSON:
		return RenderJSON(doc)
	case FormatMarkdown:
		return RenderMarkdown(doc)
	case FormatHTML:
		return RenderHTML(doc)
	default:
		return nil, fmt.Errorf("report: unsupported format %q", format)
	}
}
