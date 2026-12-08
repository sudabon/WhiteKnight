# Validation target apps. See README.md (intentionally vulnerable; never expose them).

COMPOSE := docker compose -p wk-targets -f compose.yaml -f compose.loopback.yaml

# WK_TARGETS narrows conformance to comma-separated target IDs (for example
# go-echo-vulnerable,go-echo-fixed); empty means every runnable target.
WK_TARGETS ?=
comma := ,
SERVICES := $(addprefix wk-target-,$(subst $(comma), ,$(WK_TARGETS)))

# PKG and ARGS select the conformance packages and test binary arguments, for
# example `make conformance PKG=. ARGS=-update` to rewrite the golden files.
PKG ?= ./...
ARGS ?=

# OUT is where `make pack` writes <lang>-<variant>/{source.zip,openapi.yaml}.
OUT ?= $(CURDIR)/dist

.PHONY: up down check conformance pack

up:
	$(COMPOSE) up -d --build --wait $(SERVICES)

down:
	$(COMPOSE) down -v --remove-orphans

# Static checks: manifest, OpenAPI, Compose exposure, answer leaks, fixture syntax, packaging.
check:
	cd conformance && go vet ./... && go test -count=1 ./...

# Starts the targets on a fresh database, runs the HTTP conformance tests and
# always tears everything down (volumes included) afterwards.
conformance:
	$(COMPOSE) down -v --remove-orphans
	$(COMPOSE) up -d --build --wait $(SERVICES)
	cd conformance && WK_TARGETS=$(WK_TARGETS) go test -count=1 -v -tags conformance -timeout 20m $(PKG) $(if $(ARGS),-args $(ARGS)); \
	status=$$?; cd .. && $(COMPOSE) down -v --remove-orphans; exit $$status

pack:
	cd conformance && go run ./cmd/pack -root .. -out $(OUT)
