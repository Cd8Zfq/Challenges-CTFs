#include "server.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "decoder.h"
#include "mhif.h"

#ifdef _WIN32
#  include <fcntl.h>
#  include <io.h>
#endif

static void set_binary_stdio(void)
{
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
}

static uint32_t read_le32(const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static int read_exact(void *buf, size_t len)
{
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    size_t n = fread(p, 1, len, stdin);
    if (n == 0)
      return -1;
    p += n;
    len -= n;
  }
  return 0;
}

static int write_exact(const void *buf, size_t len)
{
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    size_t n = fwrite(p, 1, len, stdout);
    if (n == 0)
      return -1;
    p += n;
    len -= n;
  }
  return 0;
}

static void send_frame(uint32_t status, const void *payload, uint32_t len)
{
  uint8_t header[8];
  put_le32(header, status);
  put_le32(header + 4, len);
  write_exact(header, sizeof(header));
  if (len > 0)
    write_exact(payload, len);
  fflush(stdout);
}

int serve_loop(void)
{
  set_binary_stdio();

  uint8_t *input = (uint8_t *)malloc(MHIF_MAX_FILE);
  if (input == NULL)
    return -1;

  for (unsigned request = 0; request < SERVER_MAX_REQUESTS; request++) {
    uint8_t frame_len_bytes[4];
    if (read_exact(frame_len_bytes, sizeof(frame_len_bytes)) != 0)
      break;

    uint32_t frame_len = read_le32(frame_len_bytes);
    if (frame_len == 0 || frame_len > MHIF_MAX_FILE) {
      send_frame(1, "invalid frame length", 20); /* strlen("invalid frame length") */
      break;
    }

    if (read_exact(input, frame_len) != 0)
      break;

    uint8_t *image = NULL;
    size_t image_len = 0;
    uint32_t width = 0, height = 0;
    uint8_t channels = 0;
    char err[256] = {0};

    int rc = decode_mhif(input, frame_len, /*keep_buffers=*/1,
                         &image, &image_len,
                         &width, &height, &channels,
                         err, sizeof(err));
    if (rc != 0) {
      const char *msg = err[0] != '\0' ? err : "decode failed";
      send_frame(2, msg, (uint32_t)strlen(msg));
      continue;
    }

    char header[160];
    size_t header_len = pam_write_header(header, sizeof(header),
                                         width, height, channels);
    if (header_len == 0) {
      send_frame(2, "pam header failed", 17);
      continue;
    }

    uint32_t total = (uint32_t)(header_len + image_len);
    uint8_t resp[8];
    put_le32(resp, 0);
    put_le32(resp + 4, total);
    write_exact(resp, sizeof(resp));
    write_exact(header, header_len);
    write_exact(image, image_len);
    fflush(stdout);

    /* `image` is intentionally leaked: see decode_mhif(keep_buffers=1). */
  }

  free(input);
  return 0;
}
