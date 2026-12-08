.PHONY: build test lint lint-selftest run semgrep-version web-build web-test web-e2e
.PHONY: compose-check deploy-init up up-targets down logs ps destroy deploy-smoke e2e

GOLANGCI_LINT ?= $(shell command -v golangci-lint 2>/dev/null || echo "$(shell go env GOPATH)/bin/golangci-lint")
SEMGREP_VERSION = $(shell awk -F'==' '/^semgrep==/{sub(/ .*/, "", $$2); print $$2; exit}' build/semgrep/requirements.txt)
DEPLOY_COMPOSE = WK_SEMGREP_VERSION="$(SEMGREP_VERSION)" docker compose -p whiteknight -f deploy/compose.yaml --env-file deploy/.env

semgrep-version:
	@printf '%s\n' "$(SEMGREP_VERSION)"

compose-check:
	@version=$${DOCKER_COMPOSE_VERSION_OVERRIDE:-$$(docker compose version --short)}; \
	if ! printf '%s\n' "$$version" | awk -F. '/^v?[0-9]+\.[0-9]+(\.[0-9]+)?([+-][[:alnum:].-]+)?$$/ { \
		sub(/^v/, "", $$1); supported = $$1 + 0 > 2 || ($$1 + 0 == 2 && $$2 + 0 >= 24) \
	} END { exit !supported }'; then \
		printf 'Docker Compose 2.24 or newer is required (found %s).\n' "$${version:-unavailable}" >&2; \
		exit 1; \
	fi

deploy-init: compose-check
	@WK_SEMGREP_VERSION="$(SEMGREP_VERSION)" deploy/scripts/init.sh

up: compose-check
	$(DEPLOY_COMPOSE) up -d --build --wait

up-targets: compose-check
	@if owner=$$(docker network inspect wk-targets --format '{{index .Labels "com.docker.compose.project"}}' 2>/dev/null); then \
		if [ "$$owner" != "whiteknight" ]; then \
			printf 'Network wk-targets is already in use by Compose project "%s".\n' "$${owner:-<unmanaged>}" >&2; \
			if [ "$$owner" = "wk-targets" ]; then \
				printf 'Stop the standalone validation targets first: make -C testdata/targets down\n' >&2; \
			elif [ -n "$$owner" ]; then \
				printf 'Stop project "%s" first (for example: docker compose -p %s down).\n' "$$owner" "$$owner" >&2; \
			else \
				printf 'Remove the conflicting wk-targets network first: docker network rm wk-targets\n' >&2; \
			fi; \
			exit 1; \
		fi; \
	fi
	$(DEPLOY_COMPOSE) -f deploy/compose.targets.yaml up -d --build --wait

down: compose-check
	$(DEPLOY_COMPOSE) down --remove-orphans

logs: compose-check
	$(DEPLOY_COMPOSE) logs --follow

ps: compose-check
	$(DEPLOY_COMPOSE) ps

destroy: compose-check
	@printf 'Delete the WhiteKnight database volume? [y/N] '; \
	read -r answer; \
	case "$$answer" in y|Y|yes|YES) ;; *) exit 1 ;; esac; \
	$(DEPLOY_COMPOSE) down -v --remove-orphans

deploy-smoke: compose-check
	@WK_SEMGREP_VERSION="$(SEMGREP_VERSION)" deploy/scripts/smoke.sh

e2e: compose-check
	@WK_SEMGREP_VERSION="$(SEMGREP_VERSION)" deploy/scripts/e2e.sh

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

web-build:
	cd web && npm ci && npm run build

web-test:
	cd web && npm run lint && npm run typecheck && npm run test

web-e2e:
	cd web && npx playwright install --with-deps chromium && npm run e2e
