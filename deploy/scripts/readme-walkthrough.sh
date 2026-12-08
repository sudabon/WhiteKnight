#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ "$(uname -s)" != Linux ]]; then
    printf 'The README walkthrough needs a Linux Docker host with sudo for the data mount.\n' >&2
    exit 1
fi
repo_dir=$(cd "$(dirname "$0")/../.." && pwd)
(cd "$repo_dir" && make compose-check)
if [[ -n $(docker ps -aq --filter label=com.docker.compose.project=whiteknight) ||
      -n $(docker volume ls -q --filter label=com.docker.compose.project=whiteknight) ||
      -n $(docker network ls -q --filter label=com.docker.compose.project=whiteknight) ]]; then
    printf 'Run the walkthrough on a Linux host without an existing WhiteKnight deployment.\n' >&2
    exit 1
fi

work=$(mktemp -d)
tree="$work/repo"
WK_IMAGE_TAG="walkthrough-$(basename "$work" | tr '[:upper:]' '[:lower:]')"
export WK_DATA_DIR="$work/data" WK_PUBLISH_PORT=0 COMPOSE_PROFILES='' WK_IMAGE_TAG
mounted=false
cleanup() {
    local status=$?
    if [[ -f "$tree/deploy/.env" ]]; then
        (cd "$tree" && printf 'yes\n' | make destroy >/dev/null) || status=1
    fi
    if "$mounted" && ! sudo -n umount "$WK_DATA_DIR"; then
        printf 'Cannot unmount the walkthrough data directory %s.\n' "$WK_DATA_DIR" >&2
        exit 1
    fi
    if [[ -d "$WK_DATA_DIR" ]]; then
        sudo -n rm -rf -- "$WK_DATA_DIR" || status=1
    fi
    rm -rf -- "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$tree"
tar -C "$repo_dir" --exclude=web/node_modules --exclude=web/dist -cf - \
    .dockerignore Makefile go.mod go.sum cmd internal build/semgrep web \
    deploy/.env.example deploy/compose.yaml deploy/engine deploy/pricing.example.yaml deploy/scripts deploy/proxy |
    tar -C "$tree" -xf -
sudo -n install -d -o 10001 -g 10001 -m 0700 "$WK_DATA_DIR"
sudo -n mount --bind "$WK_DATA_DIR" "$WK_DATA_DIR"
mounted=true
sudo -n mount -o remount,bind,noexec,nosuid,nodev "$WK_DATA_DIR"

cd "$tree"
make deploy-init > "$work/init-output"
make up
address=$(docker compose -p whiteknight -f deploy/compose.yaml --env-file deploy/.env port wk-engine 8080)
curl -fsS --max-time 10 "http://$address/healthz"
printf '\nPASS deployment walkthrough\n'
