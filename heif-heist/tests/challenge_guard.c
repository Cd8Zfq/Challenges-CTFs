/*
 * End-to-end check of the malicious MHIF file against the overlay code.
 *
 * The 64-bit heap is simulated with a single allocation:
 *
 *   [canvas 3072][chunk header 16][ctx 48][canary 64]
 *
 * This makes the test independent of the libc allocator and of the host
 * pointer size, so it runs everywhere (including wasm32) while still
 * verifying the exact byte mapping produced by tools/mhifgen.py.
 *
 * Vulnerable build: the 33-byte overflow must restore the chunk header and
 *   install magic = "OVLY" + postprocess = 0x41414141.
 * Patched build: nothing past the canvas must be written.
 *
 * Usage: challenge_guard poc.mhif
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "decoder.h"
#include "mhif.h"
#include "overlay.h"

#define CANVAS_W 128u
#define CANVAS_H 8u
#define CANVAS_SIZE (CANVAS_W * CANVAS_H * 3u)
#define CHUNK_HEADER 16u
#define CTX_SIZE 48u
#define CANARY 64u

#define WIN_SENTINEL 0x41414141u
#define CANARY_BYTE 0xAA

static int failures = 0;

static void check(const char *name, int condition)
{
  if (condition) {
    printf("  ok   %s\n", name);
  } else {
    printf("  FAIL %s\n", name);
    failures++;
  }
}

static uint32_t rd32(const uint8_t *p)
{
  uint32_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static uint64_t rd64(const uint8_t *p)
{
  uint64_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static uint8_t *read_all(const char *path, size_t *out_len)
{
  FILE *fp = fopen(path, "rb");
  if (fp == NULL)
    return NULL;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return NULL;
  }
  long n = ftell(fp);
  if (n <= 0) {
    fclose(fp);
    return NULL;
  }
  rewind(fp);
  uint8_t *buf = (uint8_t *)malloc((size_t)n);
  if (buf == NULL) {
    fclose(fp);
    return NULL;
  }
  if (fread(buf, 1, (size_t)n, fp) != (size_t)n) {
    free(buf);
    fclose(fp);
    return NULL;
  }
  fclose(fp);
  *out_len = (size_t)n;
  return buf;
}

int main(int argc, char **argv)
{
  if (argc != 2) {
    fprintf(stderr, "usage: %s poc.mhif\n", argv[0]);
    return 2;
  }

  size_t file_len = 0;
  uint8_t *file = read_all(argv[1], &file_len);
  if (file == NULL) {
    fprintf(stderr, "cannot read %s\n", argv[1]);
    return 2;
  }

  mhif_file parsed;
  char err[256] = {0};
  if (mhif_parse(file, file_len, &parsed, err, sizeof(err)) != 0) {
    fprintf(stderr, "parse error: %s\n", err);
    free(file);
    return 2;
  }

  const mhif_record *base = &parsed.items[parsed.base];
  const mhif_record *ov = &parsed.items[parsed.overlay];
  const mhif_record *iovl = &parsed.items[parsed.primary];

  if (base->width != CANVAS_W || base->height != CANVAS_H ||
      base->channels != 3) {
    fprintf(stderr, "this test only supports the challenge geometry\n");
    free(file);
    return 2;
  }
  if (iovl->blend != MHIF_BLEND_ALPHA || ov->alpha_size == 0) {
    fprintf(stderr, "the file does not use the alpha path\n");
    free(file);
    return 2;
  }

  size_t total = CANVAS_SIZE + CHUNK_HEADER + CTX_SIZE + CANARY;
  uint8_t *mem = (uint8_t *)malloc(total);
  if (mem == NULL) {
    free(file);
    return 2;
  }

  memset(mem, CANARY_BYTE, total);
  memset(mem, 0, CANVAS_SIZE);

  uint8_t *chunk = mem + CANVAS_SIZE;
  uint8_t *ctx = chunk + CHUNK_HEADER;

  /* Fake glibc chunk header of the decode context. */
  memset(chunk, 0xCC, CHUNK_HEADER);
  memset(ctx, 0, CTX_SIZE);

  pixel_image out = { CANVAS_W, CANVAS_H, 3, mem,
                      CANVAS_W * 3u, CANVAS_SIZE };
  pixel_image in = { ov->width, ov->height, base->channels,
                     file + ov->data_offset,
                     (size_t)ov->width * base->channels, ov->data_size };

  overlay_images(&out, &in, iovl->dx, iovl->dy,
                 file + ov->alpha_offset);

  printf("[*] dx=%d dy=%d overlay=%ux%u alpha=%u\n",
         iovl->dx, iovl->dy, ov->width, ov->height, ov->alpha_size);

  int tail_ok = 1;
  for (size_t i = 0; i < CANARY; i++) {
    if (ctx[CTX_SIZE + i] != CANARY_BYTE)
      tail_ok = 0;
  }

#ifdef PATCHED
  printf("[*] patched overlay: nothing may be written past the canvas\n");
  check("chunk prev_size untouched", rd64(chunk) == 0xCCCCCCCCCCCCCCCCull);
  check("chunk size untouched", rd64(chunk + 8) == 0xCCCCCCCCCCCCCCCCull);
  check("ctx.magic untouched", rd32(ctx) == 0);
  check("ctx.postprocess untouched", rd64(ctx + 8) == 0);
  check("bytes after ctx untouched", tail_ok);
#else
  printf("[*] vulnerable overlay: the 33-byte payload must hit ctx\n");
  check("chunk prev_size restored to 0", rd64(chunk) == 0);
  check("chunk size restored to 0x41", rd64(chunk + 8) == 0x41);
  check("ctx.magic == \"OVLY\"", rd32(ctx) == OVERLAY_CTX_MAGIC);
  check("ctx.flags == 0", rd32(ctx + 4) == 0);
  check("ctx.postprocess == 0x41414141",
        rd64(ctx + 8) == (uint64_t)WIN_SENTINEL);
  check("ctx.label[] untouched",
        rd64(ctx + 16) == 0 && rd64(ctx + 24) == 0 &&
        rd64(ctx + 32) == 0 && rd64(ctx + 40) == 0);
  check("bytes after ctx untouched", tail_ok);
#endif

  free(mem);
  free(file);

  if (failures != 0) {
    printf("[-] %d failure(s)\n", failures);
    return 1;
  }
  printf("[+] challenge file maps exactly onto the decode context\n");
  return 0;
}
