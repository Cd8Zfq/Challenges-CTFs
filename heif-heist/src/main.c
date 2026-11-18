#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "decoder.h"
#include "mhif.h"
#include "postprocess.h"
#include "server.h"

#define CHALLENGE_CANVAS_W 128u
#define CHALLENGE_CANVAS_H 8u
#define CHALLENGE_CHANNELS 3u
#define CHALLENGE_OVERLAY_W 160u

static void usage(const char *argv0)
{
  fprintf(stderr,
          "mhif decoder / challenge service\n"
          "\n"
          "usage:\n"
          "  %s --serve                 serve the binary protocol on stdin/stdout\n"
          "  %s --file IN OUT           decode IN and write a PAM image to OUT\n"
          "  %s --selftest              check the heap layout used by the exploit\n"
          "  %s --version               print version and useful addresses\n",
          argv0, argv0, argv0, argv0);
}

static int selftest(void)
{
  size_t base_size = (size_t)CHALLENGE_CANVAS_W * CHALLENGE_CANVAS_H *
                     CHALLENGE_CHANNELS;
  size_t overlay_size = (size_t)CHALLENGE_OVERLAY_W * CHALLENGE_CANVAS_H *
                        CHALLENGE_CHANNELS;

  uint8_t *base = (uint8_t *)malloc(base_size);
  overlay_ctx *ctx = (overlay_ctx *)malloc(sizeof(*ctx));
  uint8_t *overlay = (uint8_t *)malloc(overlay_size);
  uint8_t *alpha = (uint8_t *)malloc((size_t)CHALLENGE_OVERLAY_W *
                                     CHALLENGE_CANVAS_H);

  if (base == NULL || ctx == NULL || overlay == NULL || alpha == NULL) {
    fprintf(stderr, "selftest: allocation failed\n");
    return 2;
  }

  size_t expected = (base_size + 8 + 15) & ~(size_t)15;
  size_t delta = (size_t)((uintptr_t)ctx - (uintptr_t)base);
  size_t target = base_size + 16 + offsetof(overlay_ctx, postprocess);

  printf("sizeof(overlay_ctx)      = %zu\n", sizeof(overlay_ctx));
  printf("canvas size              = %zu\n", base_size);
  printf("overlay size             = %zu\n", overlay_size);
  printf("base=%p ctx=%p\n", (void *)base, (void *)ctx);
  printf("ctx - base               = %zu (expected %zu)\n", delta, expected);
  printf("overflow starts at       = %zu (end of canvas)\n", base_size);
  printf("ctx.postprocess at       = +%zu\n", target);
  printf("win_postprocess          = %p\n", (void *)win_postprocess);

  int ok = (delta == expected);
  fprintf(stderr, "selftest: %s\n", ok ? "OK" : "FAILED (heap layout differs)");

  free(base);
  free(ctx);
  free(overlay);
  free(alpha);
  return ok ? 0 : 2;
}

static uint8_t *read_file(const char *path, size_t *out_len)
{
  FILE *fp = fopen(path, "rb");
  if (fp == NULL) {
    fprintf(stderr, "cannot open %s\n", path);
    return NULL;
  }
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return NULL;
  }
  long size = ftell(fp);
  if (size < 0 || (unsigned long)size > MHIF_MAX_FILE) {
    fprintf(stderr, "invalid file size\n");
    fclose(fp);
    return NULL;
  }
  rewind(fp);

  uint8_t *buf = (uint8_t *)malloc((size_t)size);
  if (buf == NULL) {
    fclose(fp);
    return NULL;
  }
  if (fread(buf, 1, (size_t)size, fp) != (size_t)size) {
    fprintf(stderr, "short read\n");
    free(buf);
    fclose(fp);
    return NULL;
  }
  fclose(fp);
  *out_len = (size_t)size;
  return buf;
}

static int decode_file(const char *in_path, const char *out_path)
{
  size_t file_len = 0;
  uint8_t *file = read_file(in_path, &file_len);
  if (file == NULL)
    return 2;

  uint8_t *image = NULL;
  size_t image_len = 0;
  uint32_t width = 0, height = 0;
  uint8_t channels = 0;
  char err[256] = {0};

  int rc = decode_mhif(file, file_len, /*keep_buffers=*/0,
                       &image, &image_len,
                       &width, &height, &channels,
                       err, sizeof(err));
  free(file);
  if (rc != 0) {
    fprintf(stderr, "decode error: %s\n", err[0] != '\0' ? err : "unknown");
    return 2;
  }

  FILE *out = fopen(out_path, "wb");
  if (out == NULL) {
    fprintf(stderr, "cannot open %s for writing\n", out_path);
    free(image);
    return 2;
  }

  char header[160];
  size_t header_len = pam_write_header(header, sizeof(header),
                                       width, height, channels);
  int ok = header_len != 0 &&
           fwrite(header, 1, header_len, out) == header_len &&
           fwrite(image, 1, image_len, out) == image_len;
  fclose(out);
  free(image);

  if (!ok) {
    fprintf(stderr, "write error\n");
    return 2;
  }

  fprintf(stderr, "wrote %s (%ux%u, %u channels)\n", out_path, width, height,
          channels);
  return 0;
}

int main(int argc, char **argv)
{
  if (argc < 2) {
    usage(argv[0]);
    return 1;
  }

  if (strcmp(argv[1], "--serve") == 0)
    return serve_loop() == 0 ? 0 : 2;

  if (strcmp(argv[1], "--file") == 0) {
    if (argc != 4) {
      usage(argv[0]);
      return 1;
    }
    return decode_file(argv[2], argv[3]);
  }

  if (strcmp(argv[1], "--selftest") == 0)
    return selftest();

  if (strcmp(argv[1], "--version") == 0) {
    printf("heifd (heif-heist challenge) 1.0\n");
    printf("win_postprocess = %p\n", (void *)win_postprocess);
    return 0;
  }

  usage(argv[0]);
  return 1;
}
