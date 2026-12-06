package normalize

import "regexp"

// versionPattern accepts 3.0.x and 3.1.x, the two-part forms 3.0 and 3.1, and
// pre-release suffixes.
var versionPattern = regexp.MustCompile(`^3\.(0|1)(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$`)

// checkVersion returns the OpenAPI version of the document root.
func checkVersion(root *node) (string, error) {
	v := root.get("openapi")
	if v == nil {
		if s := root.get("swagger"); s != nil {
			return "", newError(CodeUnsupportedVersion, "#/swagger", "Swagger %s documents are not supported; only OpenAPI 3.0.x and 3.1.x are", quote(s.value))
		}
		return "", newError(CodeUnsupportedVersion, "", "the document has no openapi field; only OpenAPI 3.0.x and 3.1.x are supported")
	}
	if v.kind != scalarNode || v.tag == "!!null" {
		return "", newError(CodeUnsupportedVersion, "#/openapi", "the openapi field must be a version string")
	}
	if !versionPattern.MatchString(v.value) {
		return "", newError(CodeUnsupportedVersion, "#/openapi", "OpenAPI version %s is not supported; only 3.0.x and 3.1.x are", quote(v.value))
	}
	return v.value, nil
}
