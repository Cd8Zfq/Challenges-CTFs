#!/usr/bin/env python3
"""Property tests for the overlay bug, based on the Python model."""
from __future__ import annotations

import sys

import model

CANVAS_W, CANVAS_H = 128, 8
OVERLAY_W, OVERLAY_H = 160, 8
BPP = 3
DX = -11


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  ok   {name}")
        return
    print(f"  FAIL {name} {detail}")
    raise SystemExit(1)


def main() -> int:
    print("[*] vulnerable build")

    payload = model.compute(CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, DX, 0)
    check("clip state exists", payload is not None)
    in_x0, in_y0, out_x0, out_y0, in_w, in_h = payload
    check("in_w is inflated to out_w + |dx|", in_w == CANVAS_W - DX,
          f"(got {in_w})")
    check("in_x0 == 11", in_x0 == 11)
    check("in_h untouched", in_h == CANVAS_H)

    overflow = model.overflow_bytes(
        CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, DX, 0, BPP, alpha=True)
    check("33 bytes of heap overflow", overflow == 33, f"(got {overflow})")

    ws = model.writes(CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, DX, 0,
                      alpha=True)
    outside = [(r, x) for r, x, _sr, _sx in ws if x >= CANVAS_W]
    check("overflow happens on every row", len(set(r for r, _ in outside)) == 8)
    check("11 pixels per row", len(outside) == 11 * 8)

    last_row = [w for w in ws if w[0] == CANVAS_H - 1 and w[1] >= CANVAS_W]
    check("overflow starts at column 128", min(w[1] for w in last_row) == 128)
    check("overflow ends at column 138", max(w[1] for w in last_row) == 138)
    check("source pixels are 139..149",
          [w[3] for w in last_row] == list(range(139, 150)))

    # The memcpy path never writes out of bounds.
    overflow_copy = model.overflow_bytes(
        CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, DX, 0, BPP, alpha=False)
    check("opaque path stays in bounds", overflow_copy == 0)

    # When the buggy clip triggers (Wov > out_w + 2*|dx|), the overflow is
    # exactly |dx| pixels.
    for dx in (-1, -5, -11, -15):
        got = model.overflow_bytes(
            CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, dx, 0, BPP, alpha=True)
        check(f"dx={dx} -> {-dx * BPP} overflow bytes", got == -dx * BPP,
              f"(got {got})")

    # ... and it does not trigger for a very negative dx with this overlay.
    got = model.overflow_bytes(
        CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, -40, 0, BPP, alpha=True)
    check("dx=-40 does not trigger the width bug", got == 0, f"(got {got})")

    print("[*] patched build")
    for dx in (-1, -5, -11, -40):
        got = model.overflow_bytes(
            CANVAS_W, CANVAS_H, OVERLAY_W, OVERLAY_H, dx, 0, BPP, alpha=True,
            patched=True)
        check(f"patched dx={dx} -> no overflow", got == 0, f"(got {got})")

    print("[+] model tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
