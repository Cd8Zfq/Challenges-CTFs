/*
 * overlay.c - faithful (bug-for-bug) reimplementation of the vulnerable
 *             HeifPixelImage::overlay() from libheif.
 *
 * Upstream fixed the bug in commit 85e21ad44eba931314337300a2376b8d28f085ae
 * ("simplify overlay overlap area computation", 2025-05-05) WITHOUT a CVE
 * and without a security-flavoured commit message.
 *
 * Build with -DPATCHED to get the fixed behaviour, which is useful to show
 * that the malicious file is harmless against an up-to-date decoder.
 */
#include "overlay.h"

#include <limits.h>
#include <string.h>

#if defined(__GNUC__)
#  define NOINLINE __attribute__((noinline))
#else
#  define NOINLINE
#endif

static void blend_pixel(uint8_t *dst, const uint8_t *src, uint32_t channels,
                        uint8_t alpha)
{
  for (uint32_t c = 0; c < channels; c++) {
    uint32_t in_val = src[c];
    uint32_t out_val = dst[c];
    dst[c] = (uint8_t)((in_val * alpha + out_val * (255u - alpha)) / 255u);
  }
}

NOINLINE void overlay_images(pixel_image *out, const pixel_image *in,
                             int32_t dx, int32_t dy, const uint8_t *alpha)
{
  uint32_t in_w = in->width;
  uint32_t in_h = in->height;
  uint32_t out_w = out->width;
  uint32_t out_h = out->height;
  uint32_t bpp = out->channels;

  uint32_t in_x0, in_y0, out_x0, out_y0;

  /* INT32_MIN cannot be negated; the file format uses int16 anyway. */
  if (dx == INT32_MIN || dy == INT32_MIN)
    return;

#ifdef PATCHED
  /* ------------------------------------------------------------------ *
   * Fixed version: overlap area first, then normalize the origin.
   * (same logic as upstream 85e21ad)
   * ------------------------------------------------------------------ */
  if (dx > 0 && (uint32_t)dx >= out_w)
    return;
  else if (dx < 0 && in_w <= (uint32_t)(-dx))
    return;

  if (dy > 0 && (uint32_t)dy >= out_h)
    return;
  else if (dy < 0 && in_h <= (uint32_t)(-dy))
    return;

  if ((int64_t)dx + (int64_t)in_w > (int64_t)out_w)
    in_w = (uint32_t)((int64_t)out_w - (int64_t)dx);

  if ((int64_t)dy + (int64_t)in_h > (int64_t)out_h)
    in_h = (uint32_t)((int64_t)out_h - (int64_t)dy);

  if (dx < 0) {
    in_x0 = (uint32_t)(-dx);
    out_x0 = 0;
    in_w -= in_x0;
  } else {
    in_x0 = 0;
    out_x0 = (uint32_t)dx;
  }

  if (dy < 0) {
    in_y0 = (uint32_t)(-dy);
    out_y0 = 0;
    in_h -= in_y0;
  } else {
    in_y0 = 0;
    out_y0 = (uint32_t)dy;
  }
#else
  /* ------------------------------------------------------------------ *
   * Vulnerable version: the top/left clipping is done FIRST, then the
   * right/bottom clipping recomputes in_w/in_h from a potentially
   * negative dx/dy, which grows the width instead of shrinking it.
   * ------------------------------------------------------------------ */
  if (dx > 0 && (uint32_t)dx >= out_w)
    return;
  else if (dx < 0 && in_w <= (uint32_t)(-dx))
    return;

  if (dx < 0) {
    in_x0 = (uint32_t)(-dx);
    out_x0 = 0;
    in_w -= in_x0;
  } else {
    in_x0 = 0;
    out_x0 = (uint32_t)dx;
  }

  /* Bug #1: the comparison is performed in uint32_t, so a negative `dx` is
   * converted to a huge unsigned value and `out_w - dx` inflates in_w to
   * out_w + |dx| instead of clipping it. The clip is only reached when the
   * overlay is wide enough, i.e. in_w - 2*|dx| > out_w after the line above. */
  if ((uint32_t)dx + in_w > out_w)
    in_w = out_w - (uint32_t)dx;

  if (dy > 0 && (uint32_t)dy >= out_h)
    return;
  else if (dy < 0 && in_h <= (uint32_t)(-dy))
    return;

  if (dy < 0) {
    in_y0 = (uint32_t)(-dy);
    out_y0 = 0;
    in_h -= in_y0;
  } else {
    in_y0 = 0;
    out_y0 = (uint32_t)dy;
  }

  /* Same overflow for the vertical axis. It does not lead to an OOB write
   * because the row index is normalized below, but it does allow OOB reads
   * for negative dy. */
  if ((uint32_t)dy + in_h > out_h)
    in_h = out_h - (uint32_t)dy;
#endif

  for (uint32_t y = in_y0; y < in_h; y++) {
    const uint8_t *src_row = in->data + (size_t)y * in->stride;
    uint8_t *dst_row = out->data + (size_t)(out_y0 + y - in_y0) * out->stride;

    if (alpha == NULL) {
      /* Opaque path: upstream "memcpy" branch. The length is in_w - in_x0,
       * which always lands exactly on the canvas width. No OOB write here,
       * but the wrong in_w can turn into an out-of-bounds read. */
      memcpy(dst_row + (size_t)out_x0 * bpp,
             src_row + (size_t)in_x0 * bpp,
             (size_t)(in_w - in_x0) * bpp);
    } else {
      for (uint32_t x = in_x0; x < in_w; x++) {
        /*
         * Bug #2: `x` already starts at in_x0, but the destination offset is
         * not normalized by in_x0. When dx < 0, out_x0 == 0 and the write
         * starts |dx| pixels too far to the right. On the last row this
         * lands past the end of the canvas allocation.
         */
        uint8_t *dst = dst_row + (size_t)(out_x0 + x) * bpp;
        const uint8_t *src = src_row + (size_t)(in_x0 + x) * bpp;
        uint8_t a = alpha[(size_t)y * in->width + in_x0 + x];

        blend_pixel(dst, src, bpp, a);
      }
    }
  }
}
