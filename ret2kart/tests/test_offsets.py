#!/usr/bin/env python3
"""Sanity checks for build/offsets.json (portable, stdlib only)."""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECTED_FRAME = {
    "buffer": 0x00,
    "buffer_size": 0x20,
    "canary": 0x20,
    "saved_rbp": 0x28,
    "return_address": 0x30,
    "read_size": 0x88,
}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--offsets",
                        default=os.path.join(ROOT, "build", "offsets.json"))
    args = parser.parse_args(argv)

    with open(args.offsets, "r", encoding="utf-8") as fp:
        data = json.load(fp)

    failures = []

    def check(condition: bool, message: str) -> None:
        print(f"  {'ok  ' if condition else 'FAIL'} {message}")
        if not condition:
            failures.append(message)

    check(data.get("frame") == EXPECTED_FRAME,
          "frame offsets match src/vuln.S (+0x20 / +0x28 / +0x30)")
    check(isinstance(data.get("win"), int) and data["win"] != 0,
          "win is a non-zero absolute address")
    check(isinstance(data.get("kart_ret"), int) and data["kart_ret"] != 0,
          "kart_ret is a non-zero absolute address")
    check(data.get("win") != data.get("kart_ret"),
          "win and kart_ret are distinct")
    check(data.get("win", 0) > 0x1000 and data.get("win", 0) < (1 << 32),
          "win looks like a non-PIE text address")

    if failures:
        print(f"\n[-] {len(failures)} check(s) failed")
        return 1
    print("\n[+] offsets check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
