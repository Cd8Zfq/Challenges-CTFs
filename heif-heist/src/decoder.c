#include "decoder.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mhif.h"
#include "overlay.h"
#include "postprocess.h"

#if defined(__GNUC__)
#  define NOINLINE __attribute__((noinline))
#else
#  define NOINLINE
#endif

static int fail(char *err, size_t cap, const char *msg)
{
  if (err != NULL && cap > 0)
    snprintf(err, cap, "%s", msg);
  return -1;
}

/*
 * Keep this out of line: the compiler must reload ctx->magic and
 * ctx->postprocess after overlay_images() (a call into another translation
 * unit) may have corrupted them through the heap overflow.
 */
NOINLINE static void ctx_run(overlay_ctx *ctx, uint8_t *data, size_t len)
{
  /* volatile: force a reload of the fields at call time. The compiler cannot
   * know that overlay_images() wrote past the canvas into this object. */
  volatile overlay_ctx *vctx = ctx;
  if (vctx->magic == OVERLAY_CTX_MAGIC) {
    void (*fn)(uint8_t *, size_t) = vctx->postprocess;
    if (fn != NULL)
      fn(data, len);
  }
}

size_t pam_write_header(char *dst, size_t cap,
                        uint32_t width, uint32_t height, uint8_t channels)
{
  const char *tuple = "RGB";
  if (channels == 1)
    tuple = "GRAYSCALE";
  else if (channels == 4)
    tuple = "RGB_ALPHA";

  int n = snprintf(dst, cap,
                   "P7\n"
                   "WIDTH %u\n"
                   "HEIGHT %u\n"
                   "DEPTH %u\n"
                   "MAXVAL 255\n"
                   "TUPLTYPE %s\n"
                   "ENDHDR\n",
                   width, height, channels, tuple);
  if (n < 0 || (size_t)n >= cap)
    return 0;
  return (size_t)n;
}

int decode_mhif(const uint8_t *buf, size_t len, int keep_buffers,
                uint8_t **image_out, size_t *image_len,
                uint32_t *width, uint32_t *height, uint8_t *channels,
                char *err, size_t err_cap)
{
  mhif_file file;
  pixel_image base;
  pixel_image overlay;
  overlay_ctx *ctx = NULL;
  uint8_t *alpha = NULL;

  if (image_out == NULL || image_len == NULL)
    return fail(err, err_cap, "invalid output pointers");

  if (mhif_parse(buf, len, &file, err, err_cap) != 0)
    return -1;

  const mhif_record *base_rec = &file.items[file.base];
  const mhif_record *ov_rec = &file.items[file.overlay];
  const mhif_record *iovl = &file.items[file.primary];

  memset(&base, 0, sizeof(base));
  memset(&overlay, 0, sizeof(overlay));

  uint32_t bpp = base_rec->channels;
  size_t base_size = (size_t)base_rec->width * base_rec->height * bpp;
  size_t ov_size = (size_t)ov_rec->width * ov_rec->height * bpp;
  size_t alpha_size = (size_t)ov_rec->alpha_size;

  base.width = base_rec->width;
  base.height = base_rec->height;
  base.channels = (uint8_t)bpp;
  base.stride = (size_t)base_rec->width * bpp;
  base.size = base_size;
  base.data = (uint8_t *)malloc(base_size);
  if (base.data == NULL)
    return fail(err, err_cap, "out of memory (canvas)");

  /*
   * The decode context is allocated immediately after the canvas. Under
   * glibc this puts it 16 bytes (the next chunk header) after the end of the
   * canvas, which is exactly what the overlay overflow reaches.
   */
  ctx = (overlay_ctx *)malloc(sizeof(*ctx));
  if (ctx == NULL)
    goto oom_ctx;
  memset(ctx, 0, sizeof(*ctx));
  ctx->magic = OVERLAY_CTX_MAGIC;
  ctx->flags = 0;
  ctx->postprocess = noop_postprocess;
  snprintf(ctx->label, sizeof(ctx->label), "overlay-job");

  overlay.width = ov_rec->width;
  overlay.height = ov_rec->height;
  overlay.channels = (uint8_t)bpp;
  overlay.stride = (size_t)ov_rec->width * bpp;
  overlay.size = ov_size;
  overlay.data = (uint8_t *)malloc(ov_size);
  if (overlay.data == NULL)
    goto oom_overlay;

  if (iovl->blend == MHIF_BLEND_ALPHA) {
    /* The parser guarantees alpha_size != 0 for alpha blending. The opaque
     * path must stay alpha-free even if the item happens to carry a plane. */
    alpha = (uint8_t *)malloc(alpha_size);
    if (alpha == NULL)
      goto oom_alpha;
    memcpy(alpha, buf + ov_rec->alpha_offset, alpha_size);
  }

  memcpy(base.data, buf + base_rec->data_offset, base_size);
  memcpy(overlay.data, buf + ov_rec->data_offset, ov_size);

  overlay_images(&base, &overlay, iovl->dx, iovl->dy, alpha);

  /* Hijack point: if the overflow reached this object, win_postprocess()
   * runs instead of noop_postprocess(). */
  ctx_run(ctx, base.data, base.size);

  *image_out = base.data;
  *image_len = base.size;
  if (width != NULL)
    *width = base.width;
  if (height != NULL)
    *height = base.height;
  if (channels != NULL)
    *channels = base.channels;

  if (!keep_buffers) {
    free(ctx);
    free(overlay.data);
    free(alpha);
  }

  return 0;

oom_alpha:
  free(overlay.data);
oom_overlay:
  free(ctx);
oom_ctx:
  free(base.data);
  return fail(err, err_cap, "out of memory");
}
