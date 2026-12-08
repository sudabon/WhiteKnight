#!/usr/bin/env bash
set -euo pipefail

deploy_dir=$(cd "$(dirname "$0")/.." && pwd)
example=${1:-"$deploy_dir/.env.example"}
compose_file=${2:-"$deploy_dir/compose.yaml"}

awk '
    BEGIN {
        secret["WK_DB_PASSWORD"] = 1
        secret["WK_KEKS"] = 1
        secret["WK_LLM_API_KEY"] = 1
    }
    FILENAME == ARGV[1] {
        if (match($0, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=/)) {
            key = substr($0, 1, RLENGTH - 1)
            sub(/^[[:space:]]*/, "", key)
            if (key in defined) {
                print "duplicate environment variable: " key > "/dev/stderr"
                failed = 1
            }
            defined[key] = 1
            if ((key in secret) && substr($0, RLENGTH + 1) !~ /^[[:space:]]*$/) {
                print "secret must be empty: " key > "/dev/stderr"
                failed = 1
            }
        }
        next
    }
    {
        line = $0
        while (match(line, /\$\{[A-Za-z_][A-Za-z0-9_]*/)) {
            required[substr(line, RSTART + 2, RLENGTH - 2)] = 1
            line = substr(line, RSTART + RLENGTH)
        }
    }
    END {
        for (key in secret)
            required[key] = 1
        for (key in required) {
            if (!(key in defined)) {
                print "missing environment variable: " key > "/dev/stderr"
                failed = 1
            }
        }
        exit failed
    }
' "$example" "$compose_file"
