#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool mh_read_u8(const mh_reader *r, uint64_t off, uint8_t *out) {
    if (!mh_range_ok(r, off, 1)) return false;
    *out = r->base[off];
    return true;
}

bool mh_read_u16(const mh_reader *r, uint64_t off, uint16_t *out) {
    if (!mh_range_ok(r, off, 2)) return false;
    *out = (uint16_t)(r->base[off] | ((uint16_t)r->base[off + 1] << 8));
    return true;
}

bool mh_read_u32(const mh_reader *r, uint64_t off, uint32_t *out) {
    if (!mh_range_ok(r, off, 4)) return false;
    *out = (uint32_t)r->base[off] |
           ((uint32_t)r->base[off + 1] << 8) |
           ((uint32_t)r->base[off + 2] << 16) |
           ((uint32_t)r->base[off + 3] << 24);
    return true;
}

bool mh_read_u64(const mh_reader *r, uint64_t off, uint64_t *out) {
    uint32_t lo, hi;
    if (!mh_read_u32(r, off, &lo) || !mh_read_u32(r, off + 4, &hi)) return false;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return true;
}

size_t mh_read_bytes(const mh_reader *r, uint64_t off, void *out, size_t max_len) {
    if (off >= r->size) return 0;
    size_t avail = r->size - (size_t)off;
    size_t n = avail < max_len ? avail : max_len;
    memcpy(out, r->base + off, n);
    return n;
}

int mh_read_cstr(const mh_reader *r, uint64_t off, char *out, size_t max_len) {
    if (off >= r->size || max_len == 0) return -1;
    size_t avail = r->size - (size_t)off;
    size_t limit = (avail < max_len - 1) ? avail : max_len - 1;
    size_t i = 0;
    while (i < limit && r->base[off + i] != 0) {
        out[i] = (char)r->base[off + i];
        i++;
    }
    out[i] = 0;
    return (int)i;
}

/* ---- jbuf ---- */

#define JBUF_INIT_CAP 4096

void jbuf_init(jbuf *j) {
    j->buf = malloc(JBUF_INIT_CAP);
    j->len = 0;
    j->cap = j->buf ? JBUF_INIT_CAP : 0;
    j->oom = j->buf == NULL;
    if (j->buf) j->buf[0] = 0;
}

static void jbuf_reserve(jbuf *j, size_t extra) {
    if (j->oom) return;
    if (j->len + extra + 1 <= j->cap) return;
    size_t want = j->cap ? j->cap : JBUF_INIT_CAP;
    while (want < j->len + extra + 1) want *= 2;
    char *nb = realloc(j->buf, want);
    if (!nb) {
        j->oom = true;
        return;
    }
    j->buf = nb;
    j->cap = want;
}

void jbuf_putn(jbuf *j, const char *s, size_t n) {
    if (j->oom) return;
    jbuf_reserve(j, n);
    if (j->oom) return;
    memcpy(j->buf + j->len, s, n);
    j->len += n;
    j->buf[j->len] = 0;
}

void jbuf_put(jbuf *j, const char *s) { jbuf_putn(j, s, strlen(s)); }

void jbuf_ch(jbuf *j, char c) {
    if (j->oom) return;
    jbuf_reserve(j, 1);
    if (j->oom) return;
    j->buf[j->len++] = c;
    j->buf[j->len] = 0;
}

void jbuf_u64(jbuf *j, uint64_t v) {
    char tmp[24];
    snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)v);
    jbuf_put(j, tmp);
}

void jbuf_i64(jbuf *j, int64_t v) {
    char tmp[24];
    snprintf(tmp, sizeof tmp, "%lld", (long long)v);
    jbuf_put(j, tmp);
}

void jbuf_f64(jbuf *j, double v) {
    char tmp[40];
    snprintf(tmp, sizeof tmp, "%.4f", v);
    jbuf_put(j, tmp);
}

void jbuf_escaped(jbuf *j, const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
        case '"': jbuf_put(j, "\\\""); break;
        case '\\': jbuf_put(j, "\\\\"); break;
        case '\b': jbuf_put(j, "\\b"); break;
        case '\f': jbuf_put(j, "\\f"); break;
        case '\n': jbuf_put(j, "\\n"); break;
        case '\r': jbuf_put(j, "\\r"); break;
        case '\t': jbuf_put(j, "\\t"); break;
        default:
            /* Bytes >= 0x7f are escaped as \u00XX (Latin-1 view): the JSON
             * stays pure ASCII, so non-UTF-8 names from hostile files cannot
             * break the consumer, and every byte is still recoverable. */
            if (c < 0x20 || c >= 0x7f) {
                char tmp[8];
                snprintf(tmp, sizeof tmp, "\\u%04x", c);
                jbuf_put(j, tmp);
            } else {
                jbuf_ch(j, (char)c);
            }
        }
    }
}

void jbuf_hex(jbuf *j, uint64_t v) {
    char tmp[20];
    snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)v);
    jbuf_ch(j, '"');
    jbuf_put(j, tmp);
    jbuf_ch(j, '"');
}

char *jbuf_steal(jbuf *j) {
    if (j->oom) {
        jbuf_free(j);
        return NULL;
    }
    char *out = j->buf;
    j->buf = NULL;
    j->len = j->cap = 0;
    return out;
}

void jbuf_free(jbuf *j) {
    free(j->buf);
    j->buf = NULL;
    j->len = j->cap = 0;
    j->oom = false;
}
