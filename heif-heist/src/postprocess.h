#ifndef POSTPROCESS_H
#define POSTPROCESS_H

#include <stddef.h>
#include <stdint.h>

/* Default callback: does nothing. */
void noop_postprocess(uint8_t *data, size_t len);

/*
 * "Win" callback. Reads the flag and copies it at the beginning of the image.
 * This symbol is exported so that the challenge binary contains a convenient
 * one-gadget-style target for the heap overflow.
 */
void win_postprocess(uint8_t *data, size_t len);

/* Keep both callbacks alive even with aggressive dead-code elimination. */
extern void (*const mhif_postprocess_table[])(uint8_t *, size_t);

#endif /* POSTPROCESS_H */
