#!/usr/bin/env bash
# Regenerate SHA256SUMS and pin its hash in install.sh.
# With --check, change nothing and fail if either is out of date (used by CI).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

sums="$(find security html_generator.py lib report -type f \
    -not -path 'report/tests/*' -not -path '*/__pycache__/*' | LC_ALL=C sort | xargs sha256sum)"
pin="$(printf '%s\n' "$sums" | sha256sum | cut -d' ' -f1)"

if [ "${1:-}" = "--check" ]; then
    if [ "$sums" != "$(cat SHA256SUMS)" ] || ! grep -q "^SUMS_SHA256=\"$pin\"$" install.sh; then
        echo "Checksums are out of date: run scripts/update-checksums.sh" >&2
        exit 1
    fi
    echo "Checksums are up to date"
else
    printf '%s\n' "$sums" > SHA256SUMS
    sed -i "s/^SUMS_SHA256=.*/SUMS_SHA256=\"$pin\"/" install.sh
fi
