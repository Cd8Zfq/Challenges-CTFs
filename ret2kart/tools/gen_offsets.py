#!/usr/bin/env python3
"""Extract the fixed addresses and the frame offsets used by the exploit.

The challenge binary is non-PIE: win() and the kart_ret gadget live at
absolute addresses that do not change between runs (ASLR still randomizes
the stack and libc, which is exactly why we leak the canary instead of
guessing it).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys

WANTED = ("win", "kart_ret")

# Layout frozen by src/vuln.S.  Kept here so that offsets.json is a single
# source of truth for the exploit, the tests and the documentation.
FRAME = {
    "buffer": 0x00,
    "buffer_size": 0x20,
    "canary": 0x20,
    "saved_rbp": 0x28,
    "return_address": 0x30,
    "read_size": 0x88,
}


def run_nm(binary: str) -> dict[str, int]:
    nm = shutil.which("nm") or shutil.which("llvm-nm")
    if not nm:
        raise RuntimeError("nm/llvm-nm not found")

    out = subprocess.run([nm, "-n", binary], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "nm failed")

    symbols: dict[str, int] = {}
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                symbols[parts[2]] = int(parts[0], 16)
            except ValueError:
                continue
    return symbols


def run_readelf(binary: str) -> dict[str, int]:
    readelf = shutil.which("readelf")
    if not readelf:
        raise RuntimeError("readelf not found")

    out = subprocess.run([readelf, "-sW", binary], capture_output=True,
                         text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "readelf failed")

    symbols: dict[str, int] = {}
    for line in out.stdout.splitlines():
        match = re.match(
            r"\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+\w+\s+\w+\s+\w+\s+\w+\s+(.+)",
            line,
        )
        if not match:
            continue
        name = match.group(2).strip().split("@")[0]
        symbols[name] = int(match.group(1), 16)
    return symbols


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)

    errors = []
    symbols: dict[str, int] = {}
    for loader in (run_nm, run_readelf):
        try:
            symbols = loader(args.binary)
            break
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))

    if not symbols:
        print("could not read symbols: " + " / ".join(errors), file=sys.stderr)
        return 1

    missing = [name for name in WANTED if name not in symbols]
    if missing:
        print(f"missing symbols: {', '.join(missing)}", file=sys.stderr)
        return 1

    data: dict[str, object] = {"binary": args.binary, "frame": FRAME}
    for name in WANTED:
        data[name] = symbols[name]
        data[name + "_hex"] = f"0x{symbols[name]:x}"

    text = json.dumps(data, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fp:
            fp.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
