#include "postprocess.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void noop_postprocess(uint8_t *data, size_t len)
{
  (void)data;
  (void)len;
}

static int read_flag(char *buf, size_t cap)
{
  const char *path = getenv("FLAG_PATH");
  FILE *fp = NULL;

  if (path != NULL && path[0] != '\0')
    fp = fopen(path, "rb");
  if (fp == NULL)
    fp = fopen("/opt/flag.txt", "rb");
  if (fp == NULL)
    fp = fopen("flag.txt", "rb");
  if (fp == NULL)
    return -1;

  size_t n = fread(buf, 1, cap - 1, fp);
  fclose(fp);
  buf[n] = '\0';

  while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                   buf[n - 1] == ' ' || buf[n - 1] == '\t'))
    buf[--n] = '\0';

  return (int)n;
}

void win_postprocess(uint8_t *data, size_t len)
{
  char flag[256];
  int n = read_flag(flag, sizeof(flag));
  if (n <= 0)
    return;

  fprintf(stderr, "[win] postprocess hijacked, copying flag into the image\n");

  size_t copy = (size_t)n < len ? (size_t)n : len;
  memcpy(data, flag, copy);
}

/* Force the linker to keep the "win" callback even if nothing calls it. */
void (*const mhif_postprocess_table[])(uint8_t *, size_t) = {
  noop_postprocess,
  win_postprocess
};
