#!/usr/bin/env bash
set -euo pipefail
umask 077

deploy_dir=$(cd "$(dirname "$0")/.." && pwd)
secrets_dir="$deploy_dir/secrets"
env_file="$deploy_dir/.env"
operators_file="$secrets_dir/operators.yaml"
pricing_file="$deploy_dir/pricing.yaml"

if [[ -e "$env_file" || -L "$env_file" || -e "$operators_file" || -L "$operators_file" ]]; then
    printf 'Deployment secrets already exist. Initialization stopped.\n' >&2
    exit 1
fi
if [[ -L "$secrets_dir" ]]; then
    printf 'The deployment secrets directory must be a local directory.\n' >&2
    exit 1
fi
mkdir -p "$secrets_dir"
chmod 0700 "$secrets_dir"
staging="$secrets_dir/.init.lock"
if ! mkdir "$staging"; then
    printf 'Cannot acquire the deployment initialization lock.\n' >&2
    exit 1
fi
cleanup() {
    local status=$?
    if ((status != 0)); then
        if [[ "$staging/deploy.env" -ef "$env_file" ]]; then rm -f "$env_file"; fi
        if [[ "$staging/operators.yaml" -ef "$operators_file" ]]; then rm -f "$operators_file"; fi
        if [[ "$staging/pricing.yaml" -ef "$pricing_file" ]]; then rm -f "$pricing_file"; fi
    fi
    rm -rf "$staging"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

db_password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
kek=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
        WK_DB_PASSWORD=*) printf 'WK_DB_PASSWORD=%s\n' "$db_password" ;;
        WK_KEKS=*) printf 'WK_KEKS=k1:%s\n' "$kek" ;;
        *) printf '%s\n' "$line" ;;
    esac
done < "$deploy_dir/.env.example" > "$staging/deploy.env"

# Compose mounts these paths before the token command starts.
cp "$deploy_dir/pricing.example.yaml" "$staging/pricing.yaml"
chmod 0644 "$staging/pricing.yaml"
touch "$staging/operators.yaml"
token_output=$(
    WK_DATA_DIR="$staging" WK_DEPLOY_OPERATORS_FILE="$staging/operators.yaml" \
    WK_DEPLOY_PRICING_FILE="$staging/pricing.yaml" WK_DB_PASSWORD="$db_password" WK_KEKS="k1:$kek" \
    docker compose -p whiteknight -f "$deploy_dir/compose.yaml" --env-file "$staging/deploy.env" \
        run --build --rm --no-deps -T wk-engine gen-operator-token --id "${OPERATOR_ID:-admin}"
)
token=$(printf '%s\n' "$token_output" | sed -n 's/^token: //p')
printf '%s\n' "$token_output" | awk '/^operators:$/ { yaml = 1 } yaml' > "$staging/operators.yaml"
if [[ ! "$token" =~ ^[A-Za-z0-9_-]+$ || $(<"$staging/operators.yaml") == *"$token"* ]] ||
    ! grep -Eq '^    token_sha256: "[0-9a-f]{64}"$' "$staging/operators.yaml"; then
    printf 'Operator token generation returned an unexpected format.\n' >&2
    exit 1
fi
chmod 0644 "$staging/operators.yaml"

# The links publish complete files atomically and preserve their permissions.
ln "$staging/operators.yaml" "$operators_file"
if [[ ! -e "$pricing_file" && ! -L "$pricing_file" ]]; then
    ln "$staging/pricing.yaml" "$pricing_file"
fi
ln "$staging/deploy.env" "$env_file"
printf 'Operator token (save now): %s\n' "$token"
