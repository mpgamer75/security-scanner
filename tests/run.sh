#!/usr/bin/env bash
# Run the whole test suite: bash lib unit tests + python report unit tests.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/.." && pwd)"
fail=0

echo "== bash unit tests =="
# Files are independent: run them together, print each one's output in order.
LOGS="$(mktemp -d)"
trap 'rm -rf "$LOGS"' EXIT
pids=()
for t in "$DIR"/test_*.sh; do
    bash "$t" > "$LOGS/$(basename "$t")" 2>&1 &
    pids+=("$!")
done
i=0
for t in "$DIR"/test_*.sh; do
    wait "${pids[$i]}" || fail=1
    i=$((i + 1))
    echo "- $(basename "$t")"
    cat "$LOGS/$(basename "$t")"
done

echo ""
echo "== python unit tests =="
if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi
( cd "$ROOT" && "$PY" -m unittest discover -s report/tests -p "test_*.py" ) || fail=1
( cd "$ROOT" && "$PY" -m unittest discover -s tests/python -p "test_*.py" ) || fail=1

echo ""
if [ "$fail" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $fail
