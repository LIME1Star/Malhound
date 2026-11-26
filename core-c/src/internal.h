/* Bounds-checked cursor over an immutable file image, plus a JSON string
 * builder shared by the core translation units. */
#ifndef MH_INTERNAL_H
#define MH_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *base;
    size_t size;
} mh_reader;

static inline bool mh_range_ok(const mh_reader *r, uint64_t off, uint64_t len) {
    if (off > r->size) return false;
    if (len > r->size - off) return false;
    return true;
}
bool mh_read_u8(const mh_reader *r, uint64_t off, uint8_t *out);
bool mh_read_u16(const mh_reader *r, uint64_t off, uint16_t *out);
bool mh_read_u32(const mh_reader *r, uint64_t off, uint32_t *out);
bool mh_read_u64(const mh_reader *r, uint64_t off, uint64_t *out);
/* Copy at most max_len bytes from off into out; returns bytes copied. */
size_t mh_read_bytes(const mh_reader *r, uint64_t off, void *out, size_t max_len);
/* Read a NUL-terminated string starting at off, capped at max_len bytes.
 * Returns length written (excluding NUL), or -1 if off is out of range. */
int mh_read_cstr(const mh_reader *r, uint64_t off, char *out, size_t max_len);

/* Growable JSON buffer. All appends are safe; jbuf_escaped escapes a string
 * for JSON. jbuf_steal hands ownership to the caller (free with free()). */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    bool oom;
} jbuf;

void jbuf_init(jbuf *j);
void jbuf_put(jbuf *j, const char *s);
void jbuf_putn(jbuf *j, const char *s, size_t n);
void jbuf_ch(jbuf *j, char c);
void jbuf_u64(jbuf *j, uint64_t v);
void jbuf_i64(jbuf *j, int64_t v);
void jbuf_f64(jbuf *j, double v);
void jbuf_escaped(jbuf *j, const char *s);
void jbuf_hex(jbuf *j, uint64_t v); /* "0x..." quoted string */
char *jbuf_steal(jbuf *j);          /* NULL on OOM */
void jbuf_free(jbuf *j);

#endif /* MH_INTERNAL_H */
