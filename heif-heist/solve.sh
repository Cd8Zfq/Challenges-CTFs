#!/bin/sh
# Local solve helper. Builds everything, then runs the reference exploit.
set -eu

cd "$(dirname "$0")"

if [ "${1:-}" = "--remote" ]; then
  shift
  exec python3 exploit/exploit.py --remote "${1:?usage: ./solve.sh --remote HOST:PORT}" --verbose
fi

make
exec python3 exploit/exploit.py --local --verbose
