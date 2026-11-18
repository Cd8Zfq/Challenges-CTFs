#!/usr/bin/env bash
# Offline test-suite.  The exploit logic runs everywhere (mock TCP target);
# the game tests and the end-to-end exploit need Linux/glibc.
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD=${BUILD:-build}

echo "== offsets =="
${PYTHON:-python3} tests/test_offsets.py --offsets "$BUILD/offsets.json"

echo
echo "== exploit logic (mock target) =="
${PYTHON:-python3} tests/test_exploit_logic.py

if [ "$(uname -s)" = "Linux" ]; then
  echo
  echo "== game flow (real binary) =="
  ${PYTHON:-python3} tests/test_game.py --binary "$BUILD/ret2kart"

  echo
  echo "== end-to-end exploit =="
  bash tests/e2e.sh
else
  echo
  echo "  (Linux-only game and e2e tests skipped on $(uname -s))"
fi

echo
echo "[+] all tests passed"
