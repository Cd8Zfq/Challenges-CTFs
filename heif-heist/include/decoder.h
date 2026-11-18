#ifndef DECODER_H
#define DECODER_H

#include <stddef.h>
#include <stdint.h>

/*
 * Per-request decode context.
 *
 * This object is allocated right after the base image buffer by decode_mhif()
 * and holds a callback that is invoked once the overlay has been composited.
 * Because the vulnerable overlay writes |dx| pixels past the canvas, this
 * structure is the natural victim of the heap overflow.
 */
typedef struct {
  uint32_t magic;                        /* offset 0  */
  uint32_t flags;                        /* offset 4  */
  void (*postprocess)(uint8_t *, size_t);/* offset 8  */
  char     label[32];                    /* offset 16 */
} overlay_ctx;

#define OVERLAY_CTX_MAGIC 0x594C564Fu /* "OVLY" little endian */

#if UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(overlay_ctx) == 48, "overlay_ctx layout changed");
#endif
_Static_assert(offsetof(overlay_ctx, postprocess) == 8,
               "postprocess offset changed");

/*
 * Decode a MHIF file.
 *
 * On success returns 0 and stores the composited canvas in *image_out
 * (ownership is transferred to the caller, who must free() it). The image
 * geometry is returned so the caller can wrap it into a PAM file.
 *
 * `keep_buffers` == 0: the decode context and the overlay/alpha buffers are
 *   freed before returning (single-shot mode, ASan friendly).
 * `keep_buffers` == 1: they are intentionally leaked. The server uses this
 *   as a tiny bump allocator: every request then starts from the top chunk
 *   and the heap layout stays deterministic for the exploit.
 */
int decode_mhif(const uint8_t *buf, size_t len, int keep_buffers,
                uint8_t **image_out, size_t *image_len,
                uint32_t *width, uint32_t *height, uint8_t *channels,
                char *err, size_t err_cap);

/* Write a PAM (P7) header. Returns the header length, or 0 on error. */
size_t pam_write_header(char *dst, size_t cap,
                        uint32_t width, uint32_t height, uint8_t channels);

#endif /* DECODER_H */
