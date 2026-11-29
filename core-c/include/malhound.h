/*
 * MALHOUND core C ABI.
 *
 * The core owns low-level PE parsing and binary inspection only. It never
 * executes input. Every parse is defensive: all reads are bounds-checked,
 * malformed structures are reported as anomalies with offsets, and the
 * parser always returns a result (possibly partial) instead of crashing.
 *
 * All strings returned from mh_*_json functions are heap-allocated and must
 * be released with mh_free_string. All mh_pe handles are released with
 * mh_pe_free.
 */
#ifndef MALHOUND_H
#define MALHOUND_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define MH_API __declspec(dllexport)
#else
#define MH_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct mh_pe mh_pe;

typedef enum {
    MH_OK = 0,
    MH_ERR_NOT_PE = 1,      /* not a PE file at all (bad DOS/PE signature) */
    MH_ERR_TRUNCATED = 2,   /* too short to contain required headers */
    MH_ERR_UNSUPPORTED = 3, /* valid PE, unsupported machine/format */
    MH_ERR_NOMEM = 4
} mh_status;

/* Load a file image from memory. Never fails on malformed content beyond
 * the minimal signature checks; structural problems become anomalies. */
MH_API mh_status mh_pe_open(const uint8_t *data, size_t size, mh_pe **out);
MH_API void mh_pe_free(mh_pe *pe);
MH_API void mh_free_string(char *s);

/* Full static structural inspection as one JSON document:
 * headers, data directories, sections, imports, exports, anomalies,
 * structural indicators. */
MH_API char *mh_pe_structure_json(const mh_pe *pe);

/* Section + whole-file entropy as JSON. */
MH_API char *mh_pe_entropy_json(const mh_pe *pe);

/* Number of anomalies found during parsing. */
MH_API size_t mh_pe_anomaly_count(const mh_pe *pe);

/* Override the structure-JSON output budget in bytes (0 restores the
 * 8 MiB default). Producers stop emitting items past the budget and the
 * output reports truncated:true with per-table dropped counts. */
MH_API void mh_pe_set_output_budget(mh_pe *pe, size_t bytes);

#ifdef __cplusplus
}
#endif

#endif /* MALHOUND_H */
