#include "fixtures.h"

#include <stdlib.h>
#include <string.h>

static void w16(uint8_t *b, size_t off, uint16_t v) {
    b[off] = (uint8_t)(v & 0xFF);
    b[off + 1] = (uint8_t)(v >> 8);
}
static void w32(uint8_t *b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xFF);
    b[off + 1] = (uint8_t)((v >> 8) & 0xFF);
    b[off + 2] = (uint8_t)((v >> 16) & 0xFF);
    b[off + 3] = (uint8_t)((v >> 24) & 0xFF);
}

/*
 * Layout (file offsets):
 *   0x000  DOS header + stub (e_lfanew = 0x80)
 *   0x080  PE signature
 *   0x084  COFF header (20 bytes): 2 sections
 *   0x098  Optional header PE32 (224 bytes, 16 dirs)
 *   0x178  Section table: .text, .idata (80 bytes)
 *   0x400  .text raw data (0x200)
 *   0x600  .idata raw data (0x200):
 *            0x600 import descriptor (ILT rva 0x2100, name rva 0x2140,
 *                 FT rva 0x2200)
 *            0x614 null descriptor
 *            ILT at file 0x700 (rva 0x2100): hint/name rva 0x2160, 0
 *            file 0x740 (rva 0x2140): "KERNEL32.dll"
 *            file 0x760 (rva 0x2160): hint 0 + "ExitProcess"
 *            FT at file 0x800 (rva 0x2200): same entries
 */
uint8_t *mh_fixture_min_pe32(size_t *out_size) {
    size_t size = 0xA00;
    uint8_t *b = calloc(1, size);
    if (!b) return NULL;

    b[0] = 'M'; b[1] = 'Z';
    w32(b, 0x3C, 0x80);

    memcpy(b + 0x80, "PE\0\0", 4);
    w16(b, 0x84, 0x014C);      /* machine: i386 */
    w16(b, 0x86, 2);           /* sections */
    w32(b, 0x88, 0x00000000);  /* timestamp: zero (also yields indicator) */
    w16(b, 0x94, 224);         /* size of optional header */
    w16(b, 0x96, 0x0102);      /* executable, 32-bit */

    size_t o = 0x98;
    w16(b, o + 0, 0x10B);      /* PE32 */
    w32(b, o + 16, 0x1000);    /* entry rva -> .text */
    w32(b, o + 28, 0x400000);  /* image base */
    w32(b, o + 32, 0x1000);    /* section align */
    w32(b, o + 36, 0x200);     /* file align */
    w32(b, o + 56, 0x3000);    /* size of image */
    w32(b, o + 60, 0x400);     /* size of headers */
    w16(b, o + 68, 3);         /* console */
    w32(b, o + 92, 16);        /* number of dirs */
    w32(b, o + 96 + 8, 0x2000);   /* import dir rva */
    w32(b, o + 96 + 12, 40);      /* import dir size */

    size_t s = 0x98 + 224;
    memcpy(b + s, ".text\0\0\0", 8);
    w32(b, s + 8, 0x200);      /* vsize */
    w32(b, s + 12, 0x1000);    /* vaddr */
    w32(b, s + 16, 0x200);     /* raw size */
    w32(b, s + 20, 0x400);     /* raw ptr */
    w32(b, s + 36, 0x60000020);/* code | exec | read */

    memcpy(b + s + 40, ".idata\0\0", 8);
    w32(b, s + 48, 0x300);
    w32(b, s + 52, 0x2000);
    w32(b, s + 56, 0x300);
    w32(b, s + 60, 0x600);
    w32(b, s + 76, 0x40000040);/* initialized data | read */

    /* .text: ret */
    b[0x400] = 0xC3;

    /* import descriptor */
    w32(b, 0x600 + 0, 0x2100);  /* ILT rva */
    w32(b, 0x600 + 12, 0x2140); /* name rva */
    w32(b, 0x600 + 16, 0x2200); /* FT rva */
    /* ILT at file 0x700 */
    w32(b, 0x700, 0x2160);
    w32(b, 0x704, 0);
    /* DLL name */
    memcpy(b + 0x740, "KERNEL32.dll", 13);
    /* hint/name */
    w16(b, 0x760, 0);
    memcpy(b + 0x762, "ExitProcess", 12);
    /* FT at file 0x800 */
    w32(b, 0x800, 0x2160);
    w32(b, 0x804, 0);

    *out_size = size;
    return b;
}

uint8_t *mh_fixture_truncated_pe32(size_t keep_len, size_t *out_size) {
    size_t full = 0;
    uint8_t *b = mh_fixture_min_pe32(&full);
    if (!b) return NULL;
    if (keep_len < full) {
        uint8_t *t = realloc(b, keep_len);
        if (!t) {
            free(b);
            return NULL;
        }
        b = t;
        *out_size = keep_len;
        return b;
    }
    *out_size = full;
    return b;
}

uint8_t *mh_fixture_not_pe(size_t *out_size) {
    size_t size = 256;
    uint8_t *b = calloc(1, size);
    if (!b) return NULL;
    memcpy(b, "this is plainly not a PE file at all", 36);
    *out_size = size;
    return b;
}
