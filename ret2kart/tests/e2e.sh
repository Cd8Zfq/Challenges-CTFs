#!/usr/bin/env bash
# End-to-end: build, run the reference exploit a few times, expect the flag.
set -euo pipefail
cd "$(dirname "$0")/.."

make >/dev/null

run_once() {
  local out
  out=$(${PYTHON:-python3} exploit/exploit.py --local)
  echo "  $out"
  if ! grep -q "GCDxGLORY{" <<<"$out"; then
    echo "FAIL: exploit did not recover the flag"
    exit 1
  fi
}

echo "== local ret2win exploit (3 runs) =="
for _ in 1 2 3; do
  run_once
done

echo "[+] e2e passed"
