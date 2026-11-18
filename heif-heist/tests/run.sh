#!/usr/bin/env bash
# Full offline test-suite. Requires a C compiler, make and python3.
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD=${BUILD:-build}
CC=${CC:-cc}

echo "== selftest (heap layout) =="
"$BUILD/heifd" --selftest

echo
echo "== parser regression tests =="
python3 tests/test_mhif.py --binary "$BUILD/heifd"

echo
echo "== overlay model =="
PYTHONPATH=tests python3 tests/test_overlay_model.py

echo
echo "== overlay guard (vulnerable build) =="
"$CC" -std=c11 -O1 -Iinclude tests/overlay_guard.c src/overlay.c \
  -o "$BUILD/overlay_guard"
"$BUILD/overlay_guard"

echo
echo "== overlay guard (patched build) =="
"$CC" -std=c11 -O1 -DPATCHED -Iinclude tests/overlay_guard.c src/overlay.c \
  -o "$BUILD/overlay_guard_patched"
"$BUILD/overlay_guard_patched"

echo
echo "== challenge file maps onto the decode context =="
python3 tools/mhifgen.py poc "$BUILD/challenge_poc.mhif" --win 0x41414141 >/dev/null
"$CC" -std=c11 -O1 -Iinclude tests/challenge_guard.c src/overlay.c src/mhif.c \
  -o "$BUILD/challenge_guard"
"$BUILD/challenge_guard" "$BUILD/challenge_poc.mhif"

echo
echo "== challenge file is inert on the patched build =="
"$CC" -std=c11 -O1 -DPATCHED -Iinclude tests/challenge_guard.c \
  src/overlay.c src/mhif.c -o "$BUILD/challenge_guard_patched"
"$BUILD/challenge_guard_patched" "$BUILD/challenge_poc.mhif"

echo
echo "== ASan: the malicious file must be caught =="
python3 tools/mhifgen.py poc "$BUILD/poc.mhif" --win 0x41414141 >/dev/null
if ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
     "$BUILD/asan/heifd" --file "$BUILD/poc.mhif" "$BUILD/poc.pam" \
     2>"$BUILD/asan.log"; then
  echo "  FAIL ASan did not catch the overflow"
  exit 1
fi
if ! grep -q "AddressSanitizer" "$BUILD/asan.log"; then
  echo "  FAIL no AddressSanitizer report"
  cat "$BUILD/asan.log"
  exit 1
fi
echo "  ok   ASan reported the heap-buffer-overflow"

echo
echo "== patched build must not be exploitable =="
"$BUILD/patched/heifd" --file "$BUILD/poc.mhif" "$BUILD/patched.pam"
if grep -aq "GCDxGLORY{" "$BUILD/patched.pam"; then
  echo "  FAIL patched build was exploited"
  exit 1
fi
echo "  ok   patched build is safe"

echo
echo "[+] all tests passed"
