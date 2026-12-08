#!/usr/bin/env bash
# Verifies that the outbound-request lint rules still catch violations.
# It copies testdata/lint/violation.go.txt into the temporary package
# internal/zz_lintselftest, runs golangci-lint on it, and succeeds only if
# lint fails and forbidigo reports every line marked "// want-forbidigo".
# The temporary package is always removed on exit.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lint="${GOLANGCI_LINT:-golangci-lint}"
src="$root/testdata/lint/violation.go.txt"
pkg_dir="$root/internal/zz_lintselftest"

if [ -e "$pkg_dir" ]; then
  echo "lint-selftest: $pkg_dir already exists; remove it and run again" >&2
  exit 2
fi

cleanup() { rm -rf "$pkg_dir"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir "$pkg_dir"
cp "$src" "$pkg_dir/violation.go"

set +e
# --uniq-by-line=false keeps forbidigo reports on lines that other linters also flag.
output="$(cd "$root" && "$lint" run --uniq-by-line=false --max-same-issues=0 --max-issues-per-linter=0 ./internal/zz_lintselftest/... 2>&1)"
status=$?
set -e

if [ "$status" -eq 0 ]; then
  echo "lint-selftest: golangci-lint passed on deliberate violations" >&2
  exit 1
fi

expected=0
missing=0
while IFS=: read -r line _; do
  expected=$((expected + 1))
  if ! grep -Eq "violation\.go:${line}:[0-9]+: .*\(forbidigo\)" <<<"$output"; then
    echo "lint-selftest: forbidigo did not report violation.go:${line}" >&2
    missing=$((missing + 1))
  fi
done < <(grep -n '// want-forbidigo' "$src")

if [ "$expected" -eq 0 ] || [ "$missing" -ne 0 ]; then
  echo "$output" >&2
  echo "lint-selftest: FAILED (${missing} of ${expected} expected violations not reported)" >&2
  exit 1
fi

if grep -Eq "violation\.go:[0-9]+:[0-9]+: .*(StatusOK|MethodGet).*\(forbidigo\)" <<<"$output"; then
  echo "lint-selftest: forbidigo flagged server-side identifiers" >&2
  exit 1
fi

echo "lint-selftest: OK (golangci-lint exit ${status}; ${expected} violations reported by forbidigo)"
