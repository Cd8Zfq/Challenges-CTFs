#ifndef OVERLAY_H
#define OVERLAY_H

#include <stddef.h>
#include <stdint.h>

/* A tightly packed, interleaved pixel buffer. */
typedef struct {
  uint32_t width;
  uint32_t height;
  uint8_t  channels;  /* 1, 3 or 4 */
  uint8_t *data;
  size_t   stride;    /* width * channels */
  size_t   size;      /* height * stride  */
} pixel_image;

/*
 * Composite `in` on top of `out` at offset (dx, dy).
 *
 * `alpha` is either NULL (opaque copy path, memcpy) or a width*height array
 * of 8-bit alpha values (one byte per overlay pixel). This mirrors
 * HeifPixelImage::overlay() from libheif, including the negative-offset
 * clipping bug fixed by upstream commit 85e21ad.
 *
 * Build with -DPATCHED to compile the fixed version.
 */
void overlay_images(pixel_image *out, const pixel_image *in,
                    int32_t dx, int32_t dy, const uint8_t *alpha);

#endif /* OVERLAY_H */
