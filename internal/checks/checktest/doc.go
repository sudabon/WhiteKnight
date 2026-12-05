// Package checktest provides an offline contract test kit for [checks.Check] plugins.
//
// Check implementers use [Run] in unit tests to verify that a plugin obeys the
// framework contract without making real network connections:
//   - Valid vulnerability class identifier and immutable Class / Destructive values
//   - Valid and deterministic Propose output (no Sender provided, zero sends)
//   - Valid and deterministic Plan output across fresh TargetEnv instances (identical canonical JSON)
//   - Strict plan compliance during Verify (only planned requests, each sent at most once)
//   - Evidence rules (no vulnerable verdict without a received response and non-blank reasoning,
//     and never returning vulnerable in the auto-generated all-send-error scenario)
//   - Matching expected verdicts for every scripted scenario
//
// # Building a Suite
//
// Construct a [Suite] and pass it to [Run]:
//
//  1. Set Model to a [*model.CanonicalModel] containing the endpoints and metadata your Check inspects.
//  2. Set NewEnv to a factory returning a fresh [*checks.TargetEnv] with identical contents on every call
//     (used to detect non-determinism across repeated Plan invocations).
//  3. Add one or more [Scenario] entries. For each scenario, provide Responses keyed by plan entry index
//     (0-based, matching the slice returned by Plan) and set ExpectedVerdict.
//  4. Call checktest.Run(t, myCheck, suite) from a standard Go test (ideally with `go test -race`).
//
// This package is intended for tests only and must not be imported by production code.
package checktest
