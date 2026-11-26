/* In-memory PE fixture builder used by the parser tests. Builds a minimal
 * but structurally real PE32 image with one import (KERNEL32.dll
 * ExitProcess) and two sections, plus malformed variants. */
#ifndef MH_FIXTURES_H
#define MH_FIXTURES_H

#include <stddef.h>
#include <stdint.h>

/* Returns a malloc'd buffer with a minimal valid PE32. *out_size set. */
uint8_t *mh_fixture_min_pe32(size_t *out_size);

/* Same builder, then truncates the image to keep_len bytes (malformed). */
uint8_t *mh_fixture_truncated_pe32(size_t keep_len, size_t *out_size);

/* Not a PE at all. */
uint8_t *mh_fixture_not_pe(size_t *out_size);

#endif
