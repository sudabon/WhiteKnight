package static

import (
	"cmp"
	"slices"
)

func sortWarnings(warnings []Warning) {
	slices.SortFunc(warnings, func(a, b Warning) int {
		if c := cmp.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.EndpointID, b.EndpointID); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})
}

func sortRoutes(routes []Route) {
	slices.SortFunc(routes, func(a, b Route) int {
		if c := cmp.Compare(a.Framework, b.Framework); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RegFile, b.RegFile); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RegLine, b.RegLine); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Method, b.Method); c != 0 {
			return c
		}
		return cmp.Compare(a.RawPath, b.RawPath)
	})
}
