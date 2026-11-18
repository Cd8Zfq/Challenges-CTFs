#include "mhif.h"

#include <stdio.h>
#include <string.h>

static int fail(char *err, size_t cap, const char *msg)
{
  if (err != NULL && cap > 0)
    snprintf(err, cap, "%s", msg);
  return -1;
}

static int range_ok(uint32_t offset, uint32_t length, size_t file_size)
{
  uint64_t end = (uint64_t)offset + (uint64_t)length;
  return end <= (uint64_t)file_size;
}

const mhif_record *mhif_find(const mhif_file *file, uint16_t id)
{
  for (size_t i = 0; i < file->item_count; i++) {
    if (file->items[i].id == id)
      return &file->items[i];
  }
  return NULL;
}

static size_t index_of(const mhif_file *file, uint16_t id)
{
  for (size_t i = 0; i < file->item_count; i++) {
    if (file->items[i].id == id)
      return i;
  }
  return (size_t)-1;
}

int mhif_parse(const uint8_t *data, size_t size, mhif_file *out,
               char *err, size_t err_cap)
{
  if (size < MHIF_HEADER_SIZE)
    return fail(err, err_cap, "file smaller than the MHIF header");

  memset(out, 0, sizeof(*out));
  memcpy(&out->header, data, sizeof(out->header));

  if (memcmp(out->header.magic, MHIF_MAGIC, 4) != 0)
    return fail(err, err_cap, "bad magic (expected MHIF)");
  if (out->header.version != MHIF_VERSION)
    return fail(err, err_cap, "unsupported MHIF version");
  if (out->header.item_count == 0 || out->header.item_count > MHIF_MAX_ITEMS)
    return fail(err, err_cap, "invalid item_count");

  uint64_t table_size = (uint64_t)MHIF_HEADER_SIZE +
                        (uint64_t)out->header.item_count * MHIF_RECORD_SIZE;
  if (table_size > size)
    return fail(err, err_cap, "truncated item table");

  out->item_count = out->header.item_count;
  memcpy(out->items, data + MHIF_HEADER_SIZE,
         out->item_count * sizeof(mhif_record));

  for (size_t i = 0; i < out->item_count; i++) {
    const mhif_record *rec = &out->items[i];

    if (rec->kind != MHIF_KIND_IMAGE && rec->kind != MHIF_KIND_IOVL)
      return fail(err, err_cap, "unknown item kind");

    for (size_t j = 0; j < i; j++) {
      if (out->items[j].id == rec->id)
        return fail(err, err_cap, "duplicate item id");
    }

    if (rec->kind == MHIF_KIND_IOVL) {
      if (rec->blend != MHIF_BLEND_OPAQUE && rec->blend != MHIF_BLEND_ALPHA)
        return fail(err, err_cap, "unknown blend mode");
      continue;
    }

    if (rec->channels != 1 && rec->channels != 3 && rec->channels != 4)
      return fail(err, err_cap, "unsupported channel count");
    if (rec->width == 0 || rec->height == 0 ||
        rec->width > MHIF_MAX_DIMENSION || rec->height > MHIF_MAX_DIMENSION)
      return fail(err, err_cap, "invalid image dimensions");

    uint64_t pixels = (uint64_t)rec->width * rec->height;
    if (pixels > MHIF_MAX_PIXELS)
      return fail(err, err_cap, "image is too large");

    uint64_t expected = pixels * rec->channels;
    if (rec->data_size != expected)
      return fail(err, err_cap, "data_size does not match dimensions");
    if (!range_ok(rec->data_offset, rec->data_size, size))
      return fail(err, err_cap, "image payload outside the file");

    if (rec->alpha_size != 0) {
      if (rec->alpha_size != pixels)
        return fail(err, err_cap, "alpha_size does not match dimensions");
      if (!range_ok(rec->alpha_offset, rec->alpha_size, size))
        return fail(err, err_cap, "alpha payload outside the file");
    }
  }

  /* The primary item is the IOVL item with id 1. */
  out->primary = index_of(out, 1);
  if (out->primary == (size_t)-1)
    return fail(err, err_cap, "missing primary item (id 1)");
  if (out->items[out->primary].kind != MHIF_KIND_IOVL)
    return fail(err, err_cap, "primary item is not an IOVL");

  const mhif_record *iovl = &out->items[out->primary];

  out->base = index_of(out, iovl->base_id);
  out->overlay = index_of(out, iovl->overlay_id);
  if (out->base == (size_t)-1 || out->overlay == (size_t)-1)
    return fail(err, err_cap, "IOVL references a missing item");
  if (out->items[out->base].kind != MHIF_KIND_IMAGE ||
      out->items[out->overlay].kind != MHIF_KIND_IMAGE)
    return fail(err, err_cap, "IOVL must reference image items");
  if (out->items[out->base].channels != out->items[out->overlay].channels)
    return fail(err, err_cap, "base and overlay must use the same channels");

  if (iovl->blend == MHIF_BLEND_ALPHA &&
      out->items[out->overlay].alpha_size == 0)
    return fail(err, err_cap, "alpha blending requires an alpha plane");

  return 0;
}
