#!/usr/bin/env bash
set -euo pipefail
umask 077

deploy_dir=$(cd "$(dirname "$0")/.." && pwd)
repo_dir=$(dirname "$deploy_dir")
run_dir="$repo_dir/.e2e/run"
artifacts_dir="$repo_dir/.e2e/artifacts"
e2e_llm="${E2E_LLM:-fake}"
e2e_keep="${E2E_KEEP:-0}"
project="wk-e2e"

if [[ "$e2e_llm" != "fake" && "$e2e_llm" != "real" ]]; then
    printf 'Unsupported E2E_LLM=%q (expected "fake" or "real").\n' "$e2e_llm" >&2
    exit 2
fi

if [[ "$e2e_llm" == "real" ]]; then
    if [[ -z "${E2E_LLM_BASE_URL:-}" || -z "${E2E_LLM_MODEL:-}" ]]; then
        printf 'E2E_LLM=real requires E2E_LLM_BASE_URL and E2E_LLM_MODEL.\n' >&2
        exit 2
    fi
fi

# 1. Pre-checks: Compose version and wk-targets network conflict.
(cd "$repo_dir" && make -s compose-check)

if owner=$(docker network inspect wk-targets --format '{{index .Labels "com.docker.compose.project"}}' 2>/dev/null); then
    if [[ "$owner" != "$project" ]]; then
        printf 'Network wk-targets is already in use by Compose project "%s".\n' "${owner:-<unmanaged>}" >&2
        if [[ "$owner" == "wk-targets" ]]; then
            printf 'Stop the standalone validation targets first: make -C testdata/targets down\n' >&2
        elif [[ -n "$owner" ]]; then
            printf 'Stop project "%s" first (for example: docker compose -p %s down).\n' "$owner" "$owner" >&2
        else
            printf 'Remove the conflicting wk-targets network first: docker network rm wk-targets\n' >&2
        fi
        exit 1
    fi
fi

semgrep_version="${WK_SEMGREP_VERSION:-$(awk -F'==' '/^semgrep==/{sub(/ .*/, "", $2); print $2; exit}' "$repo_dir/build/semgrep/requirements.txt")}"
if [[ -z "$semgrep_version" ]]; then
    printf 'Could not determine Semgrep version from build/semgrep/requirements.txt.\n' >&2
    exit 1
fi

compose_files=(
    -f "$deploy_dir/compose.yaml"
    -f "$deploy_dir/compose.targets.yaml"
    -f "$deploy_dir/compose.e2e.yaml"
)
if [[ "$e2e_llm" == "real" ]]; then
    compose_files+=(-f "$deploy_dir/compose.e2e-real-llm.yaml")
fi

compose() {
    docker compose --project-directory "$deploy_dir" -p "$project" \
        --env-file "$run_dir/env" \
        "${compose_files[@]}" \
        "$@"
}

sha256_text() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
    else
        printf 'Neither sha256sum nor shasum is available.\n' >&2
        exit 1
    fi
}

cleanup() {
    local status=$?
    local cleanup_status=0
    if [[ "$e2e_keep" == "1" ]]; then
        printf 'E2E_KEEP=1: preserving Compose project %s and %s for inspection.\n' "$project" "$run_dir" >&2
        exit "$status"
    fi
    if [[ -f "$run_dir/env" ]]; then
        compose --profile runner --profile disabled down -v --remove-orphans >/dev/null 2>&1 || cleanup_status=1
    fi
    rm -rf -- "$run_dir" || cleanup_status=1
    if ((cleanup_status != 0)); then
        printf 'FAIL cleanup of E2E project %s\n' "$project" >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 2. Generate ephemeral secrets and runtime env.
rm -rf -- "$run_dir" "$artifacts_dir"
mkdir -p "$run_dir" "$artifacts_dir"
chmod 0700 "$run_dir"
chmod 0755 "$artifacts_dir"

db_password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
kek_raw=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
operator_token=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
operator_hash=$(sha256_text "$operator_token")

if [[ "$e2e_llm" == "real" ]]; then
    llm_api_key="${E2E_LLM_API_KEY:-}"
    llm_base_url="$E2E_LLM_BASE_URL"
    llm_model="$E2E_LLM_MODEL"
else
    llm_api_key=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
    llm_base_url="http://wk-fake-llm:8080/v1"
    llm_model="e2e-fake-model"
fi

cat > "$run_dir/operators.yaml" <<YAML
operators:
  - id: e2e-operator
    token_sha256: "$operator_hash"
YAML
chmod 0644 "$run_dir/operators.yaml"

cat > "$run_dir/env" <<ENV
COMPOSE_PROFILES=
WK_IMAGE_TAG=e2e-local
WK_E2E_IMAGE_TAG=e2e-local
WK_SEMGREP_VERSION=$semgrep_version
WK_DB_PASSWORD=$db_password
WK_KEKS=k1:$kek_raw
WK_ACTIVE_KEK_ID=k1
WK_DATA_DIR=$run_dir
WK_DEPLOY_OPERATORS_FILE=$run_dir/operators.yaml
WK_DEPLOY_PRICING_FILE=$deploy_dir/e2e/pricing.yaml
WK_CORE_SUBNET=${WK_CORE_SUBNET:-172.29.10.0/24}
WK_EGRESS_SUBNET=${WK_EGRESS_SUBNET:-172.29.20.0/24}
WK_E2E_SUBNET=${WK_E2E_SUBNET:-172.29.72.0/24}
WK_E2E_CANARY_SUBNET=${WK_E2E_CANARY_SUBNET:-172.29.71.0/24}
WK_ENGINE_MEM_LIMIT=${WK_ENGINE_MEM_LIMIT:-8g}
WK_LLM_ENABLED=true
WK_LLM_BASE_URL=$llm_base_url
WK_LLM_MODEL=$llm_model
WK_LLM_API_KEY=$llm_api_key
E2E_LLM_MODE=$e2e_llm
E2E_LLM_BASE_URL=$llm_base_url
E2E_LLM_MODEL=$llm_model
E2E_LLM_API_KEY=$llm_api_key
E2E_OPERATOR_TOKEN=$operator_token
E2E_ARTIFACTS_HOST_DIR=$artifacts_dir
ENV
chmod 0600 "$run_dir/env"

{
    printf 'db_password\t%s\n' "$db_password"
    printf 'kek\t%s\n' "$kek_raw"
    printf 'operator_token\t%s\n' "$operator_token"
    if [[ -n "$llm_api_key" ]]; then
        printf 'llm_api_key\t%s\n' "$llm_api_key"
    fi
    awk '
        /^[[:space:]]*-[[:space:]]*\{.*token:/ {
            line = $0
            sub(/.*token:[[:space:]]*/, "", line)
            sub(/[[:space:]]*[,}].*/, "", line)
            gsub(/^["'\'']|["'\'']$/, "", line)
            if (length(line) > 0) {
                printf "target_token_%d\t%s\n", ++n, line
            }
        }
    ' "$repo_dir/testdata/targets/manifest.yaml"
} > "$run_dir/secrets.tsv"
chmod 0600 "$run_dir/secrets.tsv"

# 3. Start isolated E2E stack and wait for healthchecks.
compose up -d --build --wait

overall_status=0

# 4. Run acceptance E2E Go test runner.
if ! compose run --build --rm wk-e2e-runner; then
    printf 'FAIL wk-e2e-runner\n' >&2
    overall_status=1
fi

# 5. Run Web Console Playwright smoke test (only when runner created V-go-echo).
if ((overall_status == 0)); then
    if ! compose run --build --rm wk-e2e-ui; then
        printf 'FAIL wk-e2e-ui\n' >&2
        overall_status=1
    fi
fi

# 6. Post-checks: log redaction and engine internal-network isolation.
compose logs --no-color wk-engine wk-db > "$run_dir/service-logs" 2>&1 || true
if ! "$deploy_dir/scripts/scan-logs.sh" "$run_dir/secrets.tsv" "$run_dir/service-logs"; then
    printf 'FAIL log redaction scan\n' >&2
    overall_status=1
else
    printf 'PASS log redaction scan\n'
    if ((overall_status != 0)); then
        cp "$run_dir/service-logs" "$artifacts_dir/service.log"
        chmod 0644 "$artifacts_dir/service.log"
    fi
fi

engine_id=$(compose ps -q wk-engine)
if [[ -z "$engine_id" ]]; then
    printf 'FAIL wk-engine container not found for network inspection\n' >&2
    overall_status=1
else
    attached_nets=$(docker inspect --format '{{range $k, $_ := .NetworkSettings.Networks}}{{$k}} {{end}}' "$engine_id")
    if [[ -z "${attached_nets// /}" ]]; then
        printf 'FAIL wk-engine has no attached networks\n' >&2
        overall_status=1
    else
        net_ok=1
        for net in $attached_nets; do
            is_internal=$(docker network inspect --format '{{.Internal}}' "$net")
            if [[ "$e2e_llm" == "real" && "$net" == "${project}_wk-egress" ]]; then
                continue
            fi
            if [[ "$is_internal" != "true" ]]; then
                printf 'FAIL wk-engine network %s is not internal (Internal=%s)\n' "$net" "$is_internal" >&2
                net_ok=0
            fi
        done
        if ((net_ok == 0)); then
            overall_status=1
        else
            printf 'PASS wk-engine network isolation (%s)\n' "$attached_nets"
        fi
    fi
fi

exit "$overall_status"
