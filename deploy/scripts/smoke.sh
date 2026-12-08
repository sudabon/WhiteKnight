#!/usr/bin/env bash
set -euo pipefail
umask 077

deploy_dir=$(cd "$(dirname "$0")/.." && pwd)
repo_dir=$(dirname "$deploy_dir")
WK_DB_PASSWORD=$(openssl rand -hex 32)
generated_kek=$(openssl rand -base64 32)
work=$(mktemp -d)
project="wk-deploy-smoke-$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
export COMPOSE_PROFILES='' WK_IMAGE_TAG="$project"
export WK_SEMGREP_VERSION="${WK_SEMGREP_VERSION:?run make deploy-smoke}"
export WK_PUBLISH_PORT=0 WK_TLS_BIND=127.0.0.1 WK_TLS_PORT=0
export WK_CORE_SUBNET=172.29.30.0/24 WK_EGRESS_SUBNET=172.29.40.0/24
export WK_DATA_DIR="$work" WK_DEPLOY_MIN_FREE_BYTES=$((64 * 1024 * 1024))
export WK_DEPLOY_ALLOW_EXEC_DATA=false WK_SMOKE_DATA_VOLUME=wk-smoke-noexec
export WK_LLM_ENABLED=false WK_LLM_MODEL='' WK_LLM_API_KEY=''
export WK_LLM_BASE_URL=http://127.0.0.1:1/v1 WK_ENGINE_MEM_LIMIT=8g
export WK_DB_PASSWORD
export WK_ACTIVE_KEK_ID=k1 WK_KEKS="k1:$generated_kek"
export WK_DEPLOY_OPERATORS_FILE="$work/operators.yaml"
export WK_DEPLOY_PRICING_FILE="$deploy_dir/pricing.example.yaml"
export WK_SMOKE_TLS_DIR="$work/tls" WK_SMOKE_TARGET_NETWORK="$project-targets"

compose() {
    docker compose --project-directory "$deploy_dir" -p "$project" --env-file "$work/env" \
        -f "${SMOKE_COMPOSE_FILE:-$deploy_dir/compose.yaml}" -f "$work/smoke.yaml" "$@"
}
targets() {
    docker compose -p "$project-targets" --env-file "$work/env" \
        -f "$repo_dir/testdata/targets/compose.yaml" -f "$work/targets.yaml" "$@"
}
cleanup() {
    local status=$? cleanup_status=0 volume
    if [[ -f "$work/targets.yaml" ]]; then
        targets down -v >/dev/null 2>&1 || cleanup_status=1
    fi
    if docker container inspect "$project-data" >/dev/null 2>&1; then
        docker rm -f "$project-data" >/dev/null || cleanup_status=1
    fi
    if [[ -f "$work/smoke.yaml" ]]; then
        for volume in wk-smoke-noexec wk-smoke-exec wk-smoke-unwritable; do
            WK_SMOKE_DATA_VOLUME="$volume" compose --profile tls down -v >/dev/null 2>&1 || cleanup_status=1
        done
    fi
    if docker image inspect "whiteknight:$WK_IMAGE_TAG" >/dev/null 2>&1; then
        docker image rm "whiteknight:$WK_IMAGE_TAG" >/dev/null || cleanup_status=1
    fi
    rm -rf "$work"
    if ((cleanup_status != 0)); then
        printf 'FAIL cleanup of %s\n' "$project" >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    printf 'FAIL %s\n' "$*" >&2
    exit 1
}

touch "$work/env"
mkdir "$WK_SMOKE_TLS_DIR"
token=$(openssl rand -hex 32)
hash=$(printf '%s' "$token" | openssl dgst -sha256 | awk '{print $NF}')
printf 'operators:\n  - id: deploy-smoke\n    token_sha256: "%s"\n' "$hash" > "$WK_DEPLOY_OPERATORS_FILE"
chmod 0644 "$WK_DEPLOY_OPERATORS_FILE"

cat > "$work/smoke.yaml" <<'YAML'
services:
  wk-engine:
    volumes:
      - ${WK_SMOKE_DATA_VOLUME}:/var/lib/whiteknight
  wk-proxy:
    volumes:
      - ${WK_SMOKE_TLS_DIR}:/certs:ro
volumes:
  wk-smoke-noexec:
    driver: local
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=256m,uid=10001,gid=10001,mode=0700,noexec,nosuid,nodev"}
  wk-smoke-exec:
    driver: local
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=256m,uid=10001,gid=10001,mode=0700,exec,nosuid,nodev"}
  wk-smoke-unwritable:
    driver: local
    driver_opts: {type: tmpfs, device: tmpfs, o: "size=256m,uid=10001,gid=10001,mode=0500,noexec,nosuid,nodev"}
YAML

if ! compose config --format json | jq -e '
  .services["wk-engine"].ports | length == 1 and .[0].host_ip == "127.0.0.1" and .[0].target == 8080
' >/dev/null; then
    fail "engine port configuration"
fi
compose up -d --build --wait
engine=$(compose ps -q wk-engine)
db=$(compose ps -q wk-db)
docker inspect "$engine" "$db" | jq -e '
  .[0] as $engine | .[1] as $db |
  $engine.Config.User == "10001:10001" and
  ($engine.HostConfig | .ReadonlyRootfs and .Init and
    (.CapDrop | index("ALL")) != null and
    (.SecurityOpt | index("no-new-privileges:true")) != null and
    any(.Ulimits[]; .Name == "core" and .Hard == 0 and .Soft == 0) and
    .PidsLimit == 512 and .Memory == 8589934592 and
    (.PortBindings | keys == ["8080/tcp"] and (.["8080/tcp"] | length == 1)) and
    .PortBindings["8080/tcp"][0].HostIp == "127.0.0.1") and
  ($db.HostConfig.PortBindings | length == 0) and
  all(.[]; .HostConfig.LogConfig |
    .Type == "json-file" and .Config["max-size"] == "10m" and .Config["max-file"] == "5")
' >/dev/null || fail "published ports and engine hardening"
printf 'PASS published ports and engine hardening\n'

expect_preflight_failure() {
    local volume=$1 reason=$2 output status
    if output=$(WK_SMOKE_DATA_VOLUME="$volume" compose run --rm --no-deps -T wk-engine serve 2>&1); then
        fail "$reason"
    else
        status=$?
    fi
    [[ "$status" == 1 && "$output" == *"$reason"* ]] || fail "$reason"
}
expect_preflight_failure wk-smoke-exec data_root_exec_allowed
expect_preflight_failure wk-smoke-unwritable data_root_not_writable
WK_SMOKE_DATA_VOLUME=wk-smoke-exec WK_DEPLOY_ALLOW_EXEC_DATA=true compose up -d --no-build --wait
compose logs --no-color wk-engine | grep -F 'warning: data_root_exec_allowed' >/dev/null ||
    fail "explicit executable-data override"
compose up -d --no-build --wait

# Keep the noexec filesystem mounted while Compose stops and recreates the engine.
docker run -d --name "$project-data" --network none \
    --mount "type=volume,src=${project}_wk-smoke-noexec,dst=/data,readonly" \
    --entrypoint sleep "whiteknight:$WK_IMAGE_TAG" infinity >/dev/null
stale_file=/var/lib/whiteknight/tmp/deploy-smoke-stale
compose exec -T wk-engine touch "$stale_file"
compose restart wk-engine
compose up -d --no-build --wait
compose exec -T wk-engine test ! -e "$stale_file" ||
    fail "scratch directory cleanup"
printf 'PASS data preflight and scratch directory cleanup\n'

base_url() {
    printf 'http://%s' "$(compose port wk-engine 8080)"
}
base=$(base_url)
if ! curl -fsS --max-time 10 -D "$work/console-headers" -o /dev/null "$base/" ||
    ! grep -qi '^Content-Security-Policy:' "$work/console-headers" ||
    ! grep -qi '^Content-Type: text/html' "$work/console-headers"; then
    fail "web console delivery"
fi
status=$(curl -sS --max-time 10 -o "$work/unauthorized.json" -D "$work/api-headers" -w '%{http_code}' "$base/api/v1/projects")
if [[ "$status" != 401 ]] || ! grep -qi '^Content-Type: application/json' "$work/api-headers"; then
    fail "unauthenticated JSON API"
fi

printf 'Disposable deployment fixture.\n' > "$work/README.txt"
(cd "$work" && zip -q source.zip README.txt)
cat > "$work/openapi.yaml" <<'YAML'
openapi: 3.0.3
info:
  title: Deployment smoke
  version: "1.0"
paths: {}
YAML
api() {
    curl -fsS --max-time 10 -H "Authorization: Bearer $token" "$@"
}
project_id=$(api --form 'metadata={"name":"Deployment smoke","start_url":"https://smoke.invalid/","allowed_api_domains":["smoke.invalid"]}' \
    --form "source_zip=@$work/source.zip" --form "openapi_yaml=@$work/openapi.yaml" \
    "$base/api/v1/projects" | jq -er '.id')
api "$base/api/v1/projects/$project_id/llm-usage" |
    jq -e 'any(.cost_forecasts[]; .pricing == "example-commercial")' >/dev/null ||
    fail "sample pricing table"
compose down
WK_LLM_ENABLED=true WK_LLM_MODEL=deploy-smoke-offline compose up -d --no-build --wait
base=$(base_url)
api "$base/api/v1/projects/$project_id" | jq -e --arg id "$project_id" '.id == $id' >/dev/null ||
    fail "persisted project"
printf 'PASS console, API authentication, persistence and offline LLM startup\n'

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -keyout "$WK_SMOKE_TLS_DIR/key.pem" -out "$WK_SMOKE_TLS_DIR/cert.pem" \
    >/dev/null 2>&1 || fail "temporary TLS certificate"
WK_LLM_ENABLED=true WK_LLM_MODEL=deploy-smoke-offline compose --profile tls up -d --no-build --wait wk-proxy
tls_address=$(compose --profile tls port wk-proxy 8443)
curl -fsS --max-time 10 --retry 3 --retry-connrefused --cacert "$WK_SMOKE_TLS_DIR/cert.pem" "https://$tls_address/healthz" |
    jq -e '.status == "ok"' >/dev/null || fail "TLS health check"
if curl -fsS --max-time 10 "http://$tls_address/healthz" 2>/dev/null | jq -e '.status == "ok"' >/dev/null 2>&1; then
    fail "plaintext proxy request"
fi
printf 'PASS TLS proxy\n'

# Use the fixed validation service to check isolation with DNS and TCP only.
cat > "$work/targets.yaml" <<'YAML'
networks:
  wk-targets:
    name: ${WK_SMOKE_TARGET_NETWORK}
YAML
targets config --format json | jq -e '
    .networks["wk-targets"].internal and all(.services[]; (.ports | length) == 0)
' >/dev/null || fail "validation network configuration"
targets up -d --wait wk-target-go-echo-fixed
targets exec -T wk-target-go-echo-fixed sh -ec '
    getent hosts targets-db >/dev/null
    if getent hosts wk-db >/dev/null 2>&1 || nc -w 3 1.1.1.1 443 </dev/null >/dev/null 2>&1; then
        exit 1
    fi
' || fail "validation network isolation"
printf 'PASS validation network isolation\n'

printf 'db_password\t%s\nkek\t%s\noperator_token\t%s\n' "$WK_DB_PASSWORD" "${WK_KEKS#*:}" "$token" > "$work/secrets"
compose logs --no-color wk-engine wk-db > "$work/service-logs"
"$deploy_dir/scripts/scan-logs.sh" "$work/secrets" "$work/service-logs" || fail "log redaction"
printf 'PASS log redaction\n'
