/*
 * Runtime proof of the overlay bug, without ASan.
 *
 * The canvas is followed by a 64-byte canary. We check:
 *   - the alpha path writes exactly |dx| * bpp bytes past the canvas;
 *   - the opaque path does not write past the canvas;
 *   - the patched build does not overflow at all.
 *
 * Compile:
 *   cc -Iinclude tests/overlay_guard.c src/overlay.c -o overlay_guard
 *   cc -Iinclude -DPATCHED tests/overlay_guard.c src/overlay.c -o guard_patched
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "overlay.h"

#define OUT_W 32
#define OUT_H 4
#define BPP 3
#define CANVAS_SIZE (OUT_W * OUT_H * BPP)
#define OV_W 48
#define OV_H 4
#define OVERLAY_SIZE (OV_W * OV_H * BPP)
#define GUARD 64
#define CANARY 0xAA

static int failures = 0;

static void check(const char *name, int condition, const char *detail)
{
  if (condition) {
    printf("  ok   %s\n", name);
  } else {
    printf("  FAIL %s %s\n", name, detail);
    failures++;
  }
}

static size_t count_modified(const uint8_t *buf, size_t from, size_t to)
{
  size_t n = 0;
  for (size_t i = from; i < to; i++)
    if (buf[i] != CANARY)
      n++;
  return n;
}

static void run_case(const char *name, int dx, int use_alpha,
                     size_t expected_overflow)
{
  size_t total = CANVAS_SIZE + GUARD;
  uint8_t *canvas = (uint8_t *)malloc(total);
  uint8_t *overlay = (uint8_t *)malloc(OVERLAY_SIZE);
  uint8_t *alpha = (uint8_t *)malloc(OV_W * OV_H);

  if (canvas == NULL || overlay == NULL || alpha == NULL) {
    printf("  FAIL %s allocation\n", name);
    failures++;
    free(canvas);
    free(overlay);
    free(alpha);
    return;
  }

  memset(canvas, CANARY, total);
  memset(overlay, 0x5A, OVERLAY_SIZE);
  memset(alpha, 255, OV_W * OV_H);

  pixel_image out = { OUT_W, OUT_H, BPP, canvas, OUT_W * BPP, CANVAS_SIZE };
  pixel_image in = { OV_W, OV_H, BPP, overlay,
                     OV_W * BPP, OVERLAY_SIZE };

  overlay_images(&out, &in, dx, 0, use_alpha ? alpha : NULL);

  size_t modified = count_modified(canvas, CANVAS_SIZE, total);
  char detail[128];
  snprintf(detail, sizeof(detail), "(expected %zu, got %zu)",
           expected_overflow, modified);
  check(name, modified == expected_overflow, detail);

  free(canvas);
  free(overlay);
  free(alpha);
}

static void run_blend_value(void)
{
  uint8_t *canvas = (uint8_t *)malloc(CANVAS_SIZE);
  uint8_t *overlay = (uint8_t *)malloc(OVERLAY_SIZE);
  uint8_t *alpha = (uint8_t *)malloc(OV_W * OV_H);
  if (canvas == NULL || overlay == NULL || alpha == NULL) {
    check("blend value", 0, "(allocation)");
    free(canvas);
    free(overlay);
    free(alpha);
    return;
  }

  memset(canvas, 0xAA, CANVAS_SIZE);
  memset(overlay, 0x5A, OVERLAY_SIZE);
  memset(alpha, 128, OV_W * OV_H);

  pixel_image out = { OUT_W, OUT_H, BPP, canvas, OUT_W * BPP, CANVAS_SIZE };
  pixel_image in = { OV_W, OV_H, BPP, overlay,
                     OV_W * BPP, OVERLAY_SIZE };
  overlay_images(&out, &in, 2, 1, alpha);

  /* pixel (2,1) receives overlay pixel (0,1) with alpha 128 over 0xAA */
  uint8_t expected = (uint8_t)((0x5A * 128 + 0xAA * 127) / 255);
  uint8_t got = canvas[(1 * OUT_W + 2) * BPP];
  char detail[128];
  snprintf(detail, sizeof(detail), "(expected 0x%02x, got 0x%02x)",
           expected, got);
  check("alpha blending math", got == expected, detail);

  free(canvas);
  free(overlay);
  free(alpha);
}

int main(void)
{
#ifdef PATCHED
  printf("[*] patched overlay\n");
  run_case("alpha dx=-3 writes nothing past the canvas", -3, 1, 0);
  run_case("alpha dx=-11 writes nothing past the canvas", -11, 1, 0);
#else
  printf("[*] vulnerable overlay\n");
  run_case("opaque dx=-3 does not write past the canvas", -3, 0, 0);
  run_case("alpha dx=-3 writes 9 bytes past the canvas", -3, 1, 9);
  run_case("alpha dx=+5 writes nothing past the canvas", 5, 1, 0);
  run_case("alpha dx=-48 (fully outside) writes nothing", -48, 1, 0);
#endif
  run_blend_value();

  if (failures != 0) {
    printf("[-] %d failure(s)\n", failures);
    return 1;
  }
  printf("[+] overlay guard tests passed\n");
  return 0;
}
