#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Usage: %s SECRET_LIST LOG_FILE\n' "$0" >&2
    printf 'SECRET_LIST contains one label and value per line, separated by a tab.\n' >&2
    exit 2
fi

awk '
    FILENAME == ARGV[1] {
        i = index($0, "\t")
        kind = substr($0, 1, i - 1)
        if (!i || kind !~ /^[A-Za-z0-9_-]+$/) {
            print "invalid secret-list record" > "/dev/stderr"
            failed = 1
            next
        }
        value = substr($0, i + 1)
        if (length(value)) {
            values[++count] = value
            kinds[count] = kind
        }
        next
    }
    {
        for (i = 1; i <= count; i++) {
            kind = kinds[i]
            if (!(kind in matches) && index($0, values[i])) {
                matches[kind] = 1
                print "secret found in deployment logs: " kind > "/dev/stderr"
                failed = 1
            }
        }
    }
    END { if (failed) exit 1 }
' "$1" "$2"
