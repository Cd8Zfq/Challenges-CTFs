"""Pure-Python model of the vulnerable overlay loop.

Used by the test-suite (and by the exploit author) to reason about exactly
how many bytes the bug writes, without needing a compiler.
"""

UINT32_MAX = 0xFFFFFFFF


def _u32(x: int) -> int:
    return x & UINT32_MAX


def compute(out_w, out_h, in_w, in_h, dx, dy, patched=False):
    """Return (in_x0, in_y0, out_x0, out_y0, in_w, in_h) or None."""
    if dx > 0 and dx >= out_w:
        return None
    if dx < 0 and in_w <= -dx:
        return None

    if patched:
        if dy > 0 and dy >= out_h:
            return None
        if dy < 0 and in_h <= -dy:
            return None

        if dx + in_w > out_w:
            in_w = out_w - dx
        if dy + in_h > out_h:
            in_h = out_h - dy

        if dx < 0:
            in_x0, out_x0 = -dx, 0
            in_w -= in_x0
        else:
            in_x0, out_x0 = 0, dx

        if dy < 0:
            in_y0, out_y0 = -dy, 0
            in_h -= in_y0
        else:
            in_y0, out_y0 = 0, dy

        return in_x0, in_y0, out_x0, out_y0, in_w, in_h

    # Vulnerable order: left/top clipping, then right/bottom clipping with
    # unsigned arithmetic on a possibly negative dx/dy.
    if dx < 0:
        in_x0, out_x0 = -dx, 0
        in_w -= in_x0
    else:
        in_x0, out_x0 = 0, dx

    if _u32(_u32(dx) + in_w) > out_w:
        in_w = _u32(out_w - _u32(dx))

    if dy > 0 and dy >= out_h:
        return None
    if dy < 0 and in_h <= -dy:
        return None

    if dy < 0:
        in_y0, out_y0 = -dy, 0
        in_h -= in_y0
    else:
        in_y0, out_y0 = 0, dy

    if _u32(_u32(dy) + in_h) > out_h:
        in_h = _u32(out_h - _u32(dy))

    return in_x0, in_y0, out_x0, out_y0, in_w, in_h


def writes(out_w, out_h, in_w, in_h, dx, dy, alpha=True, patched=False):
    """Return the list of (dst_row, dst_x, src_row, src_x) writes.

    With alpha=False, the memcpy path is modelled as a set of byte ranges and
    each element of the returned list represents one pixel-wide chunk.
    """
    state = compute(out_w, out_h, in_w, in_h, dx, dy, patched=patched)
    if state is None:
        return []
    in_x0, in_y0, out_x0, out_y0, in_w, in_h = state

    result = []
    for y in range(in_y0, in_h):
        dst_row = out_y0 + y - in_y0
        if alpha:
            for x in range(in_x0, in_w):
                result.append((dst_row, out_x0 + x, y, in_x0 + x))
        else:
            length = in_w - in_x0
            for i in range(length):
                result.append((dst_row, out_x0 + i, y, in_x0 + i))
    return result


def overflow_bytes(out_w, out_h, in_w, in_h, dx, dy, bpp, alpha=True,
                   patched=False):
    """Number of bytes written past the end of a tightly packed out image."""
    end = out_w * out_h
    maximum = -1
    for dst_row, dst_x, _src_row, _src_x in writes(
            out_w, out_h, in_w, in_h, dx, dy, alpha=alpha, patched=patched):
        offset = dst_row * out_w + dst_x
        if offset > maximum:
            maximum = offset
    if maximum < end:
        return 0
    return (maximum + 1 - end) * bpp
