package normalize

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

// targetsDir holds the validation target apps of #7 (add-validation-target-apps).
var targetsDir = filepath.Join("..", "..", "testdata", "targets")

// TestValidationTargetsOpenAPI normalizes the OpenAPI document of every
// validation target variant.
func TestValidationTargetsOpenAPI(t *testing.T) {
	if _, err := os.Stat(targetsDir); errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s does not exist yet; it is added by the add-validation-target-apps change", targetsDir)
	}
	for _, app := range []string{"go-echo", "node-express", "python-fastapi"} {
		for _, variant := range []string{"vulnerable", "fixed"} {
			name := app + "/" + variant
			t.Run(name, func(t *testing.T) {
				doc, err := os.ReadFile(filepath.Join(targetsDir, app, variant, "openapi.yaml")) // #nosec G304 -- Fixed paths under the repository's testdata.
				if err != nil {
					t.Fatal(err)
				}
				m := normalizeBytes(t, doc)

				mustEndpoint(t, m, "GET /orders/{id}")
				order := mustObject(t, m, "order")
				found := false
				for _, ref := range order.IDParams {
					found = found || ref == model.EndpointParamRef{EndpointID: "GET /orders/{id}", Param: "id"}
				}
				if !found {
					t.Errorf("order IDParams = %+v, want (GET /orders/{id}, id)", order.IDParams)
				}

				search := mustEndpoint(t, m, "GET /products/search")
				category := mustParam(t, search, "category", model.ParamInQuery)
				if len(category.Example) == 0 {
					t.Errorf("category = %+v, want an example value", category)
				}

				if n := countWarnings(m, WarnExternalRefUnresolved) + countWarnings(m, WarnRefUnresolved); n != 0 {
					t.Errorf("%d reference warnings: %+v", n, m.Warnings)
				}
			})
		}
	}
}
