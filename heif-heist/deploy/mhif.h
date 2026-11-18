/*
 * MHIF - Mini HEIF-like container (challenge format)
 *
 * This is NOT the real ISO BMFF / HEIF format. It is a deliberately small
 * container that keeps the parts we care about for the challenge:
 *   - one primary item which is a derived "iovl" (image overlay) item
 *   - a base image and an overlay image, with an integer offset (dx, dy)
 *   - an optional 8-bit alpha plane for the overlay
 *
 * Layout (little endian):
 *
 *   offset 0  : mhif_header (16 bytes)
 *   offset 16 : item_count * mhif_record (40 bytes each)
 *   ...       : item payloads (image data / alpha planes)
 *
 * All offsets in a record are absolute file offsets.
 */
#ifndef MHIF_H
#define MHIF_H

#include <stddef.h>
#include <stdint.h>

#define MHIF_MAGIC          "MHIF"
#define MHIF_VERSION        1
#define MHIF_HEADER_SIZE    16
#define MHIF_RECORD_SIZE    40
#define MHIF_MAX_ITEMS      64
#define MHIF_MAX_DIMENSION  4096
#define MHIF_MAX_PIXELS     (16u * 1024u * 1024u)
#define MHIF_MAX_FILE       (64u * 1024u * 1024u)

enum mhif_kind {
  MHIF_KIND_IMAGE = 1,  /* raw pixel item (main plane + optional alpha) */
  MHIF_KIND_IOVL  = 2   /* derived item: place overlay_id on top of base_id */
};

enum mhif_blend {
  MHIF_BLEND_OPAQUE = 0, /* plain memcpy path                               */
  MHIF_BLEND_ALPHA  = 1  /* alpha compositing path (the vulnerable one)      */
};

#pragma pack(push, 1)
typedef struct {
  char     magic[4];    /* "MHIF"           */
  uint16_t version;     /* 1                */
  uint16_t flags;       /* reserved, 0      */
  uint32_t item_count;  /* 1 .. 64          */
  uint32_t reserved;    /* 0                */
} mhif_header;

typedef struct {
  uint16_t id;
  uint8_t  kind;         /* enum mhif_kind                              */
  uint8_t  channels;     /* 1, 3 or 4 (main plane)                      */
  uint16_t width;
  uint16_t height;
  uint32_t data_offset;  /* main plane, absolute file offset            */
  uint32_t data_size;    /* width * height * channels                   */
  uint32_t alpha_offset; /* 8-bit alpha plane, 0 if absent              */
  uint32_t alpha_size;   /* width * height, or 0                        */
  uint16_t base_id;      /* IOVL only                                   */
  uint16_t overlay_id;   /* IOVL only                                   */
  int16_t  dx;           /* IOVL only: horizontal offset of the overlay */
  int16_t  dy;           /* IOVL only: vertical offset of the overlay   */
  uint8_t  blend;        /* enum mhif_blend                             */
  uint8_t  reserved[7];
} mhif_record;
#pragma pack(pop)

_Static_assert(sizeof(mhif_header) == MHIF_HEADER_SIZE, "unexpected header layout");
_Static_assert(sizeof(mhif_record) == MHIF_RECORD_SIZE, "unexpected record layout");

typedef struct {
  mhif_header header;
  mhif_record items[MHIF_MAX_ITEMS];
  size_t      item_count;
  size_t      primary;  /* index of the IOVL item with id 1 */
  size_t      base;     /* index of the base image          */
  size_t      overlay;  /* index of the overlay image       */
} mhif_file;

/* Parse and validate a MHIF file. Returns 0 on success, -1 on error
 * (a human readable reason is written into `err`). */
int mhif_parse(const uint8_t *data, size_t size, mhif_file *out,
               char *err, size_t err_cap);

/* Find an item by id, or NULL. */
const mhif_record *mhif_find(const mhif_file *file, uint16_t id);

#endif /* MHIF_H */
