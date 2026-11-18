#!/usr/bin/env python3
"""Parser / decoder regression tests (black box, through the CLI)."""
from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

from mhifgen import (  # noqa: E402
    BLEND_ALPHA, BLEND_OPAQUE, HEADER, KIND_IMAGE, KIND_IOVL, RECORD,
    Item, build, build_file, _make_sample,
)

REC = RECORD.size
HDR = HEADER.size


def record_offset(index: int) -> int:
    return HDR + index * REC


def patch(data: bytes, offset: int, fmt: str, value) -> bytes:
    buf = bytearray(data)
    struct.pack_into(fmt, buf, offset, value)
    return bytes(buf)


def run(binary: str, data: bytes):
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "in.mhif")
        dst = os.path.join(tmp, "out.pam")
        with open(src, "wb") as fp:
            fp.write(data)
        proc = subprocess.run([binary, "--file", src, dst],
                              capture_output=True, timeout=30)
        out = b""
        if os.path.exists(dst):
            with open(dst, "rb") as fp:
                out = fp.read()
        return proc.returncode, proc.stderr.decode("utf-8", "replace"), out


def expect_ok(binary: str, name: str, data: bytes) -> bytes:
    rc, err, out = run(binary, data)
    if rc != 0:
        print(f"  FAIL {name}: exit={rc} stderr={err.strip()}")
        raise SystemExit(1)
    if not out.startswith(b"P7\n"):
        print(f"  FAIL {name}: output is not a PAM image")
        raise SystemExit(1)
    print(f"  ok   {name}")
    return out


def expect_error(binary: str, name: str, data: bytes) -> None:
    rc, err, _out = run(binary, data)
    if rc == 0:
        print(f"  FAIL {name}: decoder accepted an invalid file")
        raise SystemExit(1)
    print(f"  ok   {name} ({err.strip().splitlines()[-1] if err else 'error'})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    args = parser.parse_args()
    binary = args.binary

    print("[*] valid inputs")
    sample = _make_sample()
    out = expect_ok(binary, "benign sample decodes", sample)
    body = out.split(b"ENDHDR\n", 1)[1]
    assert len(body) == 24 * 16 * 3, len(body)

    # Fully opaque overlay at offset (0,0): the canvas becomes the overlay.
    overlay = bytes([0x11, 0x22, 0x33] * (8 * 8))
    alpha = bytes([255]) * 64
    opaque = build_file(canvas_w=24, canvas_h=16, overlay_w=8, overlay_h=8,
                        dx=0, dy=0, blend=BLEND_ALPHA,
                        overlay_data=overlay, alpha_data=alpha)
    out = expect_ok(binary, "opaque overlay at (0,0)", opaque)
    body = out.split(b"ENDHDR\n", 1)[1]
    if body[0:24] != overlay[0:24]:
        print("  FAIL overlay pixels were not copied verbatim")
        raise SystemExit(1)
    # Row 8 is the first canvas row below the 8x8 overlay.
    if body[8 * 24 * 3: 8 * 24 * 3 + 24] != bytes(24):
        print("  FAIL pixels outside the overlay were modified")
        raise SystemExit(1)
    print("  ok   overlay pixels are exact")

    # With blend = 0 the alpha plane, if present, must be ignored entirely.
    opaque_ignore_alpha = build_file(
        canvas_w=24, canvas_h=16, overlay_w=8, overlay_h=8,
        dx=0, dy=0, blend=BLEND_OPAQUE,
        overlay_data=overlay, alpha_data=bytes(64))
    out = expect_ok(binary, "opaque overlay ignores the alpha plane",
                    opaque_ignore_alpha)
    body = out.split(b"ENDHDR\n", 1)[1]
    if body[0:24] != overlay[0:24]:
        print("  FAIL opaque path used the alpha plane")
        raise SystemExit(1)
    print("  ok   alpha plane ignored when blend = 0")

    print("[*] malformed inputs")
    expect_error(binary, "bad magic", b"XXXX" + sample[4:])
    expect_error(binary, "truncated header", sample[:8])
    expect_error(binary, "truncated item table", sample[:HDR + 4])
    expect_error(binary, "item_count is zero",
                 patch(sample, 8, "<I", 0))
    expect_error(binary, "item_count is too large",
                 patch(sample, 8, "<I", 999))
    expect_error(binary, "unknown item kind",
                 patch(sample, record_offset(1) + 2, "<B", 7))
    expect_error(binary, "unsupported channel count",
                 patch(sample, record_offset(1) + 3, "<B", 2))
    expect_error(binary, "width is zero",
                 patch(sample, record_offset(1) + 4, "<H", 0))
    expect_error(binary, "width is too large",
                 patch(sample, record_offset(1) + 4, "<H", 4097))
    expect_error(binary, "data_size mismatch",
                 patch(sample, record_offset(1) + 12, "<I", 1))
    expect_error(binary, "payload outside the file",
                 patch(sample, record_offset(1) + 8, "<I", len(sample) - 4))
    expect_error(binary, "duplicate item id",
                 patch(sample, record_offset(2) + 0, "<H", 2))
    expect_error(binary, "IOVL references a missing item",
                 patch(sample, record_offset(0) + 24, "<H", 99))
    # Item id 1 must be a derived IOVL item. Build a file where it is a
    # plain image instead (the IOVL is present but has another id).
    image_item = Item(id=1, kind=KIND_IMAGE, channels=3, width=24,
                      height=16, data=bytes(24 * 16 * 3))
    iovl_item = Item(id=2, kind=KIND_IOVL, channels=0, width=24, height=16,
                     base_id=1, overlay_id=1, dx=0, dy=0,
                     blend=BLEND_OPAQUE)
    expect_error(binary, "primary item is not an IOVL",
                 build([image_item, iovl_item]))

    # Change the overlay to a single-channel image: both data_size and the
    # channel count must be patched so that the channel check is reached.
    mismatch = patch(sample, record_offset(2) + 3, "<B", 1)
    mismatch = patch(mismatch, record_offset(2) + 12, "<I", 8 * 8)
    expect_error(binary, "base/overlay channel mismatch", mismatch)
    expect_error(binary, "alpha blending without an alpha plane",
                 patch(patch(sample, record_offset(2) + 20, "<I", 0),
                       record_offset(2) + 16, "<I", 0))
    expect_error(binary, "alpha_size mismatch",
                 patch(sample, record_offset(2) + 20, "<I", 63))
    expect_error(binary, "unknown blend mode",
                 patch(sample, record_offset(0) + 32, "<B", 9))

    print("[+] parser tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
