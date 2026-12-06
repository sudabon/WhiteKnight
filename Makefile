.PHONY: build test lint lint-selftest run semgrep-version

GOLANGCI_LINT ?= $(shell command -v golangci-lint 2>/dev/null || echo "$(shell go env GOPATH)/bin/golangci-lint")

semgrep-version:
	@awk -F'==' '/^semgrep==/{sub(/ .*/, "", $$2); print $$2; exit}' build/semgrep/requirements.txt

build:
	@mkdir -p bin
	go build -o bin/server ./cmd/server

test:
	go test -race ./...

lint:
	$(GOLANGCI_LINT) run ./...

# Confirms the outbound-request lint rules still reject direct HTTP/socket use.
lint-selftest:
	GOLANGCI_LINT="$(GOLANGCI_LINT)" ./scripts/lint-selftest.sh

run:
	go run ./cmd/server serve
