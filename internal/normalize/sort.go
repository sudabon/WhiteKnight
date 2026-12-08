package normalize

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// sortWarnings orders warnings by location, then code (then message, for a
// total order) and drops exact duplicates, such as those of a shared component
// reached from several endpoints.
func sortWarnings(ws []model.Warning) []model.Warning {
	slices.SortFunc(ws, func(a, b model.Warning) int {
		return cmp.Or(
			strings.Compare(a.Location, b.Location),
			strings.Compare(a.Code, b.Code),
			strings.Compare(a.Message, b.Message),
		)
	})
	return slices.Compact(ws)
}
