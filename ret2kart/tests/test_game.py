#!/usr/bin/env python3
"""Linux-only tests for the real build/ret2kart binary.

These tests exercise the game itself (not the exploit): the menu, the
format-string leak, the seven turns and the final raw read.  They are
skipped when the binary is not an ELF or cannot be spawned.

Usage:
    python3 tests/test_game.py --binary build/ret2kart
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_exploit():
    path = os.path.join(ROOT, "exploit", "exploit.py")
    spec = importlib.util.spec_from_file_location("ret2kart_exploit", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


exploit = load_exploit()
failures = 0


def check(condition: bool, message: str) -> None:
    global failures
    if condition:
        print(f"  ok   {message}")
    else:
        failures += 1
        print(f"  FAIL {message}")


def spawn(binary: str) -> "exploit.Tube":
    proc = subprocess.Popen(
        [os.path.abspath(binary)],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )
    return exploit.Tube(proc=proc)


def choose_custom(tube: "exploit.Tube") -> None:
    tube.recvuntil(b"> ")
    tube.sendall(b"4\n")
    tube.recvuntil(b"Power-Up: ")


def leak_slot(binary: str, slot: int) -> int | None:
    tube = spawn(binary)
    try:
        choose_custom(tube)
        tube.sendall(f"%{slot}$p\n".encode())
        tube.recvuntil(b"with: ")
        line = tube.recvuntil(b"\n", timeout=5.0)
        import re
        match = re.search(rb"0x[0-9a-fA-F]+", line)
        return int(match.group(0), 16) if match else None
    finally:
        tube.close()


def test_canary_leak(binary: str) -> None:
    print("== format-string canary leak ==")
    found = []
    for slot in range(6, 81):
        value = leak_slot(binary, slot)
        if exploit.looks_like_canary(value):
            found.append((slot, value))

    check(bool(found), "at least one slot looks like a stack canary")
    for slot, value in found:
        check((value & 0xFF) == 0,
              f"%{slot}$p low byte is NUL (0x{value:016x})")
        check((value >> 48) != 0,
              f"%{slot}$p top bytes are non-zero (0x{value:016x})")
    check(True, f"canary candidate slot(s): {[s for s, _ in found]}")


def test_benign_run(binary: str) -> None:
    print("== complete a race without overflow ==")
    tube = spawn(binary)
    try:
        choose_custom(tube)
        tube.sendall(b"hello\n")
        tube.recvuntil(b"with: ")
        tube.recvuntil(b"\n")
        exploit.run_race(tube)
        tube.sendall(b"hello\n")
        output = tube.recv_all(timeout=5.0)
        check(b"survived" in output, "the game reaches the end of race()")
    finally:
        tube.close()


def test_wrong_turn(binary: str) -> None:
    print("== a wrong turn loses the race ==")
    tube = spawn(binary)
    try:
        choose_custom(tube)
        tube.sendall(b"hello\n")
        tube.recvuntil(b"turn ahead: ")
        tube.sendall(b"X\n")
        output = tube.recv_all(timeout=5.0)
        check(b"CRASHED" in output, "wrong answer exits with the crash message")
    finally:
        tube.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=os.path.join(ROOT, "build",
                                                         "ret2kart"))
    args = parser.parse_args(argv)

    if not os.path.exists(args.binary):
        print(f"[-] binary not found: {args.binary} (run `make`)")
        return 1
    if os.name == "nt":
        print("[-] this test needs Linux/glibc (the binary is an ELF)")
        return 1

    test_canary_leak(args.binary)
    test_benign_run(args.binary)
    test_wrong_turn(args.binary)

    if failures:
        print(f"\n[-] {failures} check(s) failed")
        return 1
    print("\n[+] game tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
