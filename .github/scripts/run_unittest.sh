#!/usr/bin/env bash
set -uo pipefail

label="${1:?label required}"
shift

log_path="/tmp/batteryos-${label}.log"
if [ "${1:-}" = "discover" ]; then
  shift
  python -m unittest discover -s tests -p "test_*.py" -v >"${log_path}" 2>&1
else
  python -m unittest "$@" -v >"${log_path}" 2>&1
fi
status=$?

cat "${log_path}"

if [ "${status}" -ne 0 ]; then
  while IFS= read -r line; do
    line="${line//$'\r'/}"
    echo "::error title=${label} test failure::${line}"
  done < <(grep -E '^(FAIL|ERROR):|^Ran |^FAILED' "${log_path}" || true)
fi

exit "${status}"
