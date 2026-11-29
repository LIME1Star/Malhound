/*
 * Defensive Windows PE parser (PE32 and PE32+).
 *
 * Design rules (PRD section 16):
 *  - every read goes through mh_reader bounds checks;
 *  - malformed, truncated or overlapping structures are recorded as
 *    anomalies with file offsets and plain-language explanations;
 *  - the parser never executes or dereferences content as code;
 *  - parsing continues after recoverable problems and returns partial
 *    results, because partial accurate results beat no results - and the
 *    caller must see what failed.
 */
#include "internal.h"
#include "malhound.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MH_MAX_SECTIONS 96
#define MH_MAX_ANOMALIES 512
/* Hard byte budget on structure-JSON output (MH1-CORE-002, section
 * 12.2): a small hostile PE must not amplify into unbounded output
 * (audit X-5 measured 704x-3100x). Producers stop emitting items once
 * the buffer exceeds the budget and count what they dropped; the JSON
 * stays valid and says truncated:true. */
#define MH_JSON_BUDGET_DEFAULT ((size_t)8 << 20)
#define MH_MAX_DIRS 16
#define MH_NAME_LEN 256

typedef struct {
    uint64_t offset;
    char severity[8]; /* info | warn | error */
    char message[512];
} mh_anomaly;

typedef struct {
    char name[9];
    uint32_t vsize;
    uint32_t vaddr;
    uint32_t raw_size;
    uint32_t raw_ptr;
    uint32_t characteristics;
    double entropy;
} mh_section;

typedef struct {
    char name[64];
    uint32_t rva;
    uint32_t size;
} mh_datadir;

struct mh_pe {
    uint8_t *image; /* owned copy */
    size_t size;
    mh_reader r;

    uint32_t pe_off;      /* offset of PE signature */
    uint16_t machine;
    uint16_t n_sections;
    uint32_t timedate;
    uint16_t opt_size;
    uint16_t coff_flags;
    uint16_t magic;       /* 0x10b PE32, 0x20b PE32+ */
    uint32_t entry_rva;
    uint64_t image_base;
    uint32_t section_align;
    uint32_t file_align;
    uint16_t subsystem;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t opt_off;     /* file offset of optional header */
    uint32_t sec_off;     /* file offset of section table */

    mh_datadir dirs[MH_MAX_DIRS];
    uint32_t n_dirs;

    mh_section sections[MH_MAX_SECTIONS];
    uint32_t n_sections_parsed;

    mh_anomaly anomalies[MH_MAX_ANOMALIES];
    size_t n_anomalies;
    size_t n_anomalies_dropped;  /* overflow past the cap, counted */
    size_t json_budget;          /* max structure-JSON bytes; 0 = default */
};

static bool over_budget(const mh_pe *pe, const jbuf *j) {
    size_t b = pe->json_budget ? pe->json_budget : MH_JSON_BUDGET_DEFAULT;
    return j->len > b;
}

/* ---------------- anomaly recording ---------------- */

static void anomaly(mh_pe *pe, uint64_t offset, const char *sev, const char *msg) {
    if (pe->n_anomalies >= MH_MAX_ANOMALIES) {
        /* Never silent (MH1-CORE-003): the overflow is counted and the
         * count is emitted as anomalies_dropped in the structure JSON. */
        pe->n_anomalies_dropped++;
        return;
    }
    mh_anomaly *a = &pe->anomalies[pe->n_anomalies++];
    a->offset = offset;
    snprintf(a->severity, sizeof a->severity, "%s", sev);
    snprintf(a->message, sizeof a->message, "%s", msg);
}

/* ---------------- RVA mapping ---------------- */

/* Convert RVA to file offset. Returns false if unmappable. Virtual-size gaps
 * that fall inside a section but past its raw data are zero-fill: they map
 * logically but not to file bytes, so we report them as unmappable here. */
static bool rva_to_off(const mh_pe *pe, uint32_t rva, uint32_t *off) {
    for (uint32_t i = 0; i < pe->n_sections_parsed; i++) {
        const mh_section *s = &pe->sections[i];
        uint64_t span = s->vsize > s->raw_size ? s->vsize : s->raw_size;
        if ((uint64_t)rva >= s->vaddr && (uint64_t)rva < (uint64_t)s->vaddr + span) {
            uint64_t delta = (uint64_t)rva - s->vaddr;
            if (delta >= s->raw_size) return false;
            uint64_t fo = (uint64_t)s->raw_ptr + delta;
            if (fo >= pe->size) return false;
            *off = (uint32_t)fo;
            return true;
        }
    }
    /* RVAs inside the headers map 1:1. */
    if (rva < pe->size_of_headers && rva < pe->size) {
        *off = rva;
        return true;
    }
    return false;
}

static double region_entropy(const uint8_t *p, size_t n) {
    if (n == 0) return 0.0;
    uint64_t freq[256] = {0};
    for (size_t i = 0; i < n; i++) freq[p[i]]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i]) {
            double pr = (double)freq[i] / (double)n;
            e -= pr * log2(pr);
        }
    }
    return e;
}

/* ---------------- open + top-level parse ---------------- */

mh_status mh_pe_open(const uint8_t *data, size_t size, mh_pe **out) {
    if (!data || !out) return MH_ERR_TRUNCATED;
    *out = NULL;

    mh_pe *pe = calloc(1, sizeof *pe);
    if (!pe) return MH_ERR_NOMEM;
    pe->image = malloc(size ? size : 1);
    if (!pe->image) {
        free(pe);
        return MH_ERR_NOMEM;
    }
    memcpy(pe->image, data, size);
    pe->size = size;
    pe->r.base = pe->image;
    pe->r.size = size;

    /* DOS header */
    uint16_t mz = 0;
    if (!mh_read_u16(&pe->r, 0, &mz) || mz != 0x5A4D) {
        anomaly(pe, 0, "error", "Missing 'MZ' DOS signature: file is not a Windows PE executable.");
        *out = pe;
        return MH_ERR_NOT_PE;
    }
    uint32_t pe_off = 0;
    if (!mh_read_u32(&pe->r, 0x3C, &pe_off)) {
        anomaly(pe, 0x3C, "error", "File too short to contain e_lfanew (offset of PE header).");
        *out = pe;
        return MH_ERR_TRUNCATED;
    }
    if (pe_off == 0 || pe_off >= size || !mh_range_ok(&pe->r, pe_off, 4)) {
        anomaly(pe, 0x3C, "error", "e_lfanew points outside the file: PE header offset is invalid.");
        *out = pe;
        return MH_ERR_NOT_PE;
    }
    pe->pe_off = pe_off;

    uint32_t sig = 0;
    mh_read_u32(&pe->r, pe_off, &sig);
    if (sig != 0x00004550) {
        anomaly(pe, pe_off, "error", "Missing 'PE\\0\\0' signature at e_lfanew: not a PE file.");
        *out = pe;
        return MH_ERR_NOT_PE;
    }

    /* COFF header */
    uint64_t coff = (uint64_t)pe_off + 4;
    if (!mh_read_u16(&pe->r, coff, &pe->machine) ||
        !mh_read_u16(&pe->r, coff + 2, &pe->n_sections) ||
        !mh_read_u32(&pe->r, coff + 4, &pe->timedate) ||
        !mh_read_u16(&pe->r, coff + 16, &pe->opt_size) ||
        !mh_read_u16(&pe->r, coff + 18, &pe->coff_flags)) {
        anomaly(pe, coff, "error", "COFF file header is truncated.");
        *out = pe;
        return MH_ERR_TRUNCATED;
    }
    if (pe->n_sections == 0)
        anomaly(pe, coff + 2, "warn", "COFF header declares zero sections.");
    if (pe->n_sections > MH_MAX_SECTIONS)
        anomaly(pe, coff + 2, "warn", "Implausibly high section count; only the first 96 are parsed.");

    /* Optional header */
    pe->opt_off = (uint32_t)(coff + 20);
    if (pe->opt_size == 0 || !mh_range_ok(&pe->r, pe->opt_off, 2)) {
        anomaly(pe, pe->opt_off, "error", "Optional header is absent or truncated.");
    } else {
        mh_read_u16(&pe->r, pe->opt_off, &pe->magic);
        if (pe->magic != 0x10B && pe->magic != 0x20B) {
            anomaly(pe, pe->opt_off, "error",
                    "Unknown optional-header magic: not PE32 or PE32+; structural fields may be unreliable.");
        } else {
            /* MH1-CORE-001: SizeOfOptionalHeader must cover the fixed
             * fields for its magic before any field is trusted; bytes
             * past the declared size belong to the section table, not
             * to this header. On violation the fields stay zero and the
             * anomaly says they are unavailable. */
            uint32_t fixed = pe->magic == 0x10B ? 96 : 112;
            if (pe->opt_size < fixed) {
                anomaly(pe, coff + 16, "error",
                        "SizeOfOptionalHeader is smaller than the fixed "
                        "optional-header size for its magic; optional-header "
                        "fields are unavailable, not parsed.");
                goto sections;
            }
            uint64_t o = pe->opt_off;
            mh_read_u32(&pe->r, o + 16, &pe->entry_rva);
            if (pe->magic == 0x10B) {
                uint32_t ib = 0;
                mh_read_u32(&pe->r, o + 28, &ib);
                pe->image_base = ib;
                mh_read_u32(&pe->r, o + 32, &pe->section_align);
                mh_read_u32(&pe->r, o + 36, &pe->file_align);
                mh_read_u32(&pe->r, o + 56, &pe->size_of_image);
                mh_read_u32(&pe->r, o + 60, &pe->size_of_headers);
                mh_read_u16(&pe->r, o + 68, &pe->subsystem);
                mh_read_u32(&pe->r, o + 92, &pe->n_dirs);
            } else {
                mh_read_u64(&pe->r, o + 24, &pe->image_base);
                mh_read_u32(&pe->r, o + 32, &pe->section_align);
                mh_read_u32(&pe->r, o + 36, &pe->file_align);
                mh_read_u32(&pe->r, o + 56, &pe->size_of_image);
                mh_read_u32(&pe->r, o + 60, &pe->size_of_headers);
                mh_read_u16(&pe->r, o + 68, &pe->subsystem);
                mh_read_u32(&pe->r, o + 108, &pe->n_dirs);
            }
            if (pe->file_align && (pe->file_align & (pe->file_align - 1)))
                anomaly(pe, o + 36, "warn", "FileAlignment is not a power of two.");
            if (pe->n_dirs > MH_MAX_DIRS) pe->n_dirs = MH_MAX_DIRS;
            /* MH1-CORE-001: directories past the declared header size are
             * not header data; clamp and say so. */
            uint64_t dirs_fit = (pe->opt_size - fixed) / 8;
            if (pe->n_dirs > dirs_fit) {
                anomaly(pe, coff + 16, "warn",
                        "SizeOfOptionalHeader too small for the declared "
                        "data directories; only the ones inside it are used.");
                pe->n_dirs = (uint32_t)dirs_fit;
            }
            uint64_t dd = pe->magic == 0x10B ? o + 96 : o + 112;
            for (uint32_t i = 0; i < pe->n_dirs; i++) {
                if (!mh_read_u32(&pe->r, dd + i * 8, &pe->dirs[i].rva) ||
                    !mh_read_u32(&pe->r, dd + i * 8 + 4, &pe->dirs[i].size)) {
                    anomaly(pe, dd + i * 8, "warn", "Data directory table is truncated.");
                    pe->n_dirs = i;
                    break;
                }
            }
        }
    }

    /* Section table */
sections:
    pe->sec_off = pe->opt_off + pe->opt_size;
    uint32_t want = pe->n_sections < MH_MAX_SECTIONS ? pe->n_sections : MH_MAX_SECTIONS;
    for (uint32_t i = 0; i < want; i++) {
        uint64_t so = (uint64_t)pe->sec_off + (uint64_t)i * 40;
        if (!mh_range_ok(&pe->r, so, 40)) {
            anomaly(pe, so, "error", "Section table is truncated; remaining sections are missing.");
            break;
        }
        mh_section *s = &pe->sections[pe->n_sections_parsed];
        mh_read_bytes(&pe->r, so, s->name, 8);
        s->name[8] = 0;
        mh_read_u32(&pe->r, so + 8, &s->vsize);
        mh_read_u32(&pe->r, so + 12, &s->vaddr);
        mh_read_u32(&pe->r, so + 16, &s->raw_size);
        mh_read_u32(&pe->r, so + 20, &s->raw_ptr);
        mh_read_u32(&pe->r, so + 36, &s->characteristics);

        if (s->raw_size && !mh_range_ok(&pe->r, s->raw_ptr, s->raw_size))
            anomaly(pe, so + 16, "warn", "Section raw data extends past end of file.");
        size_t avail = 0;
        if (s->raw_ptr < pe->size)
            avail = (pe->size - s->raw_ptr) < s->raw_size ? pe->size - s->raw_ptr : s->raw_size;
        if (avail)
            s->entropy = region_entropy(pe->image + s->raw_ptr, avail);
        pe->n_sections_parsed++;
    }

    /* Cross-section overlap check. */
    for (uint32_t i = 0; i < pe->n_sections_parsed; i++)
        for (uint32_t k = i + 1; k < pe->n_sections_parsed; k++) {
            uint64_t a0 = pe->sections[i].raw_ptr, a1 = a0 + pe->sections[i].raw_size;
            uint64_t b0 = pe->sections[k].raw_ptr, b1 = b0 + pe->sections[k].raw_size;
            if (pe->sections[i].raw_size && pe->sections[k].raw_size && a0 < b1 && b0 < a1)
                anomaly(pe, a0 > b0 ? a0 : b0, "warn",
                        "Two sections have overlapping raw data ranges; the image layout is unusual.");
        }

    /* Entry point must land in an executable section when one exists. */
    if (pe->entry_rva) {
        bool in_exec = false, in_any = false;
        for (uint32_t i = 0; i < pe->n_sections_parsed; i++) {
            const mh_section *s = &pe->sections[i];
            uint64_t span = s->vsize > s->raw_size ? s->vsize : s->raw_size;
            if ((uint64_t)pe->entry_rva >= s->vaddr &&
                (uint64_t)pe->entry_rva < (uint64_t)s->vaddr + span) {
                in_any = true;
                if (s->characteristics & 0x20000000) in_exec = true;
            }
        }
        if (!in_any)
            anomaly(pe, pe->opt_off + 16, "warn",
                    "Entry point RVA does not fall inside any section.");
        else if (!in_exec)
            anomaly(pe, pe->opt_off + 16, "warn",
                    "Entry point is in a non-executable section.");
    }

    *out = pe;
    return MH_OK;
}

void mh_pe_free(mh_pe *pe) {
    if (!pe) return;
    free(pe->image);
    free(pe);
}

void mh_free_string(char *s) { free(s); }

size_t mh_pe_anomaly_count(const mh_pe *pe) { return pe ? pe->n_anomalies : 0; }

void mh_pe_set_output_budget(mh_pe *pe, size_t bytes) {
    if (pe) pe->json_budget = bytes;
}

/* ---------------- imports / exports ---------------- */

static const char *DIR_NAMES[MH_MAX_DIRS] = {
    "export", "import", "resource", "exception", "certificate", "reloc",
    "debug", "architecture", "globalptr", "tls", "load_config", "bound_import",
    "iat", "delay_import", "clr_header", "reserved"};

static void json_imports(mh_pe *pe, jbuf *j, uint32_t dir_index, const char *key,
                         bool delay, uint64_t *dropped_dlls,
                         uint64_t *dropped_funcs) {
    jbuf_put(j, "\""); jbuf_put(j, key); jbuf_put(j, "\":[");
    if (dir_index >= pe->n_dirs || pe->dirs[dir_index].rva == 0) {
        jbuf_put(j, "]");
        return;
    }
    uint32_t desc_off;
    if (!rva_to_off(pe, pe->dirs[dir_index].rva, &desc_off)) {
        anomaly(pe, pe->dirs[dir_index].rva, "warn",
                "Import directory RVA does not map to file data.");
        jbuf_put(j, "]");
        return;
    }
    bool first_dll = true;
    char dll[MH_NAME_LEN], name[MH_NAME_LEN];
    for (uint32_t d = 0; d < 1024; d++) {
        /* Regular import descriptor: 20 bytes (OFT@0, Name@12, FT@16).
         * Delay-load descriptor: 32 bytes (Attributes@0, DllNameRVA@4,
         * IAT@12, INT@16). Reusing the 20-byte layout for delay imports
         * (MH-001) read the IAT RVA as the DLL name. */
        uint32_t dsize = delay ? 32 : 20;
        uint64_t doff = (uint64_t)desc_off + (uint64_t)d * dsize;
        uint32_t oft = 0, name_rva = 0, ft = 0, attrs = 1;
        uint32_t name_at = delay ? 4 : 12;
        uint32_t oft_at = delay ? 16 : 0;
        uint32_t ft_at = delay ? 12 : 16;
        if (!mh_read_u32(&pe->r, doff + oft_at, &oft) ||
            !mh_read_u32(&pe->r, doff + name_at, &name_rva) ||
            !mh_read_u32(&pe->r, doff + ft_at, &ft) ||
            (delay && !mh_read_u32(&pe->r, doff, &attrs))) {
            anomaly(pe, doff, "warn", "Import descriptor table is truncated.");
            break;
        }
        if (oft == 0 && name_rva == 0 && ft == 0) break; /* null descriptor */
        if (over_budget(pe, j)) { (*dropped_dlls)++; continue; }
        if (delay && !(attrs & 1)) {
            /* Pre-VS2002 delay descriptors hold VAs, not RVAs. Not decoded;
             * reported rather than guessed. */
            anomaly(pe, doff, "warn",
                    "Delay-import descriptor uses absolute VAs (old format); not decoded.");
            continue;
        }

        if (!first_dll) jbuf_ch(j, ',');
        first_dll = false;
        uint32_t noff = 0;
        if (!rva_to_off(pe, name_rva, &noff) ||
            mh_read_cstr(&pe->r, noff, dll, sizeof dll) < 0) {
            snprintf(dll, sizeof dll, "<unreadable:0x%x>", name_rva);
            anomaly(pe, doff + name_at, "warn", "Import DLL name RVA is unmappable.");
        }
        jbuf_put(j, "{\"dll\":\""); jbuf_escaped(j, dll);
        jbuf_put(j, "\",\"functions\":[");

        /* Walk the thunk table (ILT preferred, else IAT). */
        uint32_t thunk_rva = oft ? oft : ft;
        uint32_t thunk_off = 0;
        bool first_fn = true;
        if (rva_to_off(pe, thunk_rva, &thunk_off)) {
            uint32_t stride = pe->magic == 0x20B ? 8 : 4;
            for (uint32_t t = 0; t < 4096; t++) {
                uint64_t toff = (uint64_t)thunk_off + (uint64_t)t * stride;
                uint64_t ent = 0;
                if (stride == 8) {
                    if (!mh_read_u64(&pe->r, toff, &ent)) break;
                } else {
                    uint32_t e32 = 0;
                    if (!mh_read_u32(&pe->r, toff, &e32)) break;
                    ent = e32;
                }
                if (ent == 0) break;
                if (over_budget(pe, j)) { (*dropped_funcs)++; continue; }
                if (!first_fn) jbuf_ch(j, ',');
                first_fn = false;
                uint64_t ord_flag = stride == 8 ? 0x8000000000000000ULL : 0x80000000ULL;
                if (ent & ord_flag) {
                    jbuf_put(j, "{\"ordinal\":");
                    jbuf_u64(j, ent & 0xFFFF);
                    jbuf_ch(j, '}');
                } else {
                    uint32_t hoff = 0;
                    if (rva_to_off(pe, (uint32_t)(ent & 0x7FFFFFFF), &hoff)) {
                        uint16_t hint = 0;
                        mh_read_u16(&pe->r, hoff, &hint);
                        if (mh_read_cstr(&pe->r, hoff + 2, name, sizeof name) < 0)
                            snprintf(name, sizeof name, "<unreadable>");
                        jbuf_put(j, "{\"name\":\""); jbuf_escaped(j, name);
                        jbuf_put(j, "\",\"hint\":"); jbuf_u64(j, hint);
                        jbuf_ch(j, '}');
                    } else {
                        jbuf_put(j, "{\"name\":\"<unmappable-rva>\"}");
                        anomaly(pe, toff, "warn", "Import name RVA is unmappable.");
                    }
                }
            }
        } else {
            anomaly(pe, doff, "warn", "Import thunk table RVA is unmappable.");
        }
        jbuf_put(j, "]}");
    }
    jbuf_ch(j, ']');
}

static void json_exports(mh_pe *pe, jbuf *j, uint64_t *dropped) {
    jbuf_put(j, "\"exports\":[");
    if (pe->n_dirs < 1 || pe->dirs[0].rva == 0) {
        jbuf_ch(j, ']');
        return;
    }
    uint32_t eoff = 0;
    if (!rva_to_off(pe, pe->dirs[0].rva, &eoff) ||
        !mh_range_ok(&pe->r, eoff, 40)) {
        anomaly(pe, pe->dirs[0].rva, "warn", "Export directory RVA is unmappable or truncated.");
        jbuf_ch(j, ']');
        return;
    }
    uint32_t base = 0, nfuncs = 0, nnames = 0, funcs_rva = 0, names_rva = 0, ords_rva = 0;
    mh_read_u32(&pe->r, eoff + 16, &base);
    mh_read_u32(&pe->r, eoff + 20, &nfuncs);
    mh_read_u32(&pe->r, eoff + 24, &nnames);
    mh_read_u32(&pe->r, eoff + 28, &funcs_rva);
    mh_read_u32(&pe->r, eoff + 32, &names_rva);
    mh_read_u32(&pe->r, eoff + 36, &ords_rva);
    uint32_t names_off = 0, ords_off = 0, funcs_off = 0;
    if (nnames > 65536) {
        anomaly(pe, eoff + 24, "warn", "Implausible export-name count; exports skipped.");
        jbuf_ch(j, ']');
        return;
    }
    if (!rva_to_off(pe, names_rva, &names_off) ||
        !rva_to_off(pe, ords_rva, &ords_off) ||
        !rva_to_off(pe, funcs_rva, &funcs_off)) {
        anomaly(pe, eoff, "warn", "Export tables do not map to file data.");
        jbuf_ch(j, ']');
        return;
    }
    char name[MH_NAME_LEN];
    bool first = true;
    for (uint32_t i = 0; i < nnames; i++) {
        uint32_t nrva = 0;
        uint16_t oidx = 0;
        if (!mh_read_u32(&pe->r, (uint64_t)names_off + (uint64_t)i * 4, &nrva) ||
            !mh_read_u16(&pe->r, (uint64_t)ords_off + (uint64_t)i * 2, &oidx)) {
            anomaly(pe, names_off, "warn", "Export name/ordinal tables are truncated.");
            break;
        }
        uint32_t noff = 0;
        if (!rva_to_off(pe, nrva, &noff) ||
            mh_read_cstr(&pe->r, noff, name, sizeof name) < 0)
            snprintf(name, sizeof name, "<unreadable:0x%x>", nrva);
        uint32_t frva = 0;
        if (!mh_read_u32(&pe->r, (uint64_t)funcs_off + (uint64_t)oidx * 4, &frva)) {
            anomaly(pe, funcs_off, "warn", "Export address table is truncated.");
            break;
        }
        if (over_budget(pe, j)) { (*dropped)++; continue; }
        if (!first) jbuf_ch(j, ',');
        first = false;
        jbuf_put(j, "{\"name\":\""); jbuf_escaped(j, name);
        jbuf_put(j, "\",\"ordinal\":"); jbuf_u64(j, base + oidx);
        jbuf_put(j, ",\"rva\":"); jbuf_hex(j, frva);
        jbuf_ch(j, '}');
    }
    jbuf_ch(j, ']');
}

/* ---------------- structural indicators ---------------- */

static bool known_section_name(const char *n) {
    static const char *KNOWN[] = {
        ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc",
        ".reloc", ".tls", ".pdata", ".xdata", ".debug", ".CRT", ".gfids",
        ".00cfg", ".didat", ".sdata", ".sbss", ".code", "CODE", "DATA",
        ".shared", ".init", ".page", "UPX0", "UPX1", "UPX2", ".aspack",
        ".adata", "ASPack", ".nsp0", ".nsp1", ".nsp2", ".petite", NULL};
    for (int i = 0; KNOWN[i]; i++)
        if (strcmp(n, KNOWN[i]) == 0) return true;
    return false;
}

static void json_indicator(jbuf *j, bool *first, const char *kind,
                           uint64_t offset, const char *reason) {
    if (!*first) jbuf_ch(j, ',');
    *first = false;
    jbuf_put(j, "{\"kind\":\""); jbuf_put(j, kind);
    jbuf_put(j, "\",\"offset\":"); jbuf_hex(j, offset);
    jbuf_put(j, ",\"reason\":\""); jbuf_escaped(j, reason);
    jbuf_put(j, "\",\"note\":\"Indicator only - not proof of any behavior.\"}");
}

static void json_indicators(mh_pe *pe, jbuf *j) {
    jbuf_put(j, "\"indicators\":[");
    bool first = true;
    bool headers_ok = pe->magic == 0x10B || pe->magic == 0x20B;
    for (uint32_t i = 0; headers_ok && i < pe->n_sections_parsed; i++) {
        const mh_section *s = &pe->sections[i];
        uint64_t so = (uint64_t)pe->sec_off + (uint64_t)i * 40;
        if (!known_section_name(s->name))
            json_indicator(j, &first, "unusual_section_name", so,
                           "Section name is not one of the commonly seen linker-generated names.");
        if ((s->characteristics & 0xE0000000) == 0xE0000000)
            json_indicator(j, &first, "rwx_section", so,
                           "Section is readable, writable and executable at once - unusual for linker output.");
        if (s->entropy > 7.2 && s->raw_size > 4096) {
            char reason[512];
            snprintf(reason, sizeof reason,
                     "Section entropy %.2f is unusually high; consistent with packed, encrypted or compressed data. High entropy is not proof of packing or maliciousness.",
                     s->entropy);
            json_indicator(j, &first, "high_entropy_section", so, reason);
        }
        if (s->raw_size == 0 && s->vsize > 0 && (s->characteristics & 0x20000000))
            json_indicator(j, &first, "virtual_exec_section", so,
                           "Executable section has no raw data on disk; it is materialized only in memory.");
        if (s->raw_size > s->vsize * 8 && s->vsize > 0 && s->raw_size > 65536)
            json_indicator(j, &first, "raw_virtual_size_mismatch", so,
                           "Raw size is far larger than virtual size, which is uncommon for normal sections.");
    }
    if (headers_ok && pe->timedate == 0)
        json_indicator(j, &first, "zeroed_timestamp", (uint64_t)pe->pe_off + 8,
                       "COFF timestamp is zero; compile-time information has been removed or was never set.");
    if (headers_ok && pe->timedate == 0x2A425E19)
        json_indicator(j, &first, "common_bogus_timestamp", (uint64_t)pe->pe_off + 8,
                       "COFF timestamp equals a value frequently seen in deliberately stamped or tool-generated binaries.");
    if (headers_ok && pe->n_dirs > 2 && pe->dirs[2].rva == 0)
        json_indicator(j, &first, "no_resources", (uint64_t)pe->opt_off,
                       "Binary has no resource directory: no icons, version info or manifests.");
    jbuf_ch(j, ']');
}

/* ---------------- top-level JSON ---------------- */

static const char *machine_name(uint16_t m) {
    switch (m) {
    case 0x014C: return "x86 (I386)";
    case 0x8664: return "x86-64 (AMD64)";
    case 0x01C0: return "ARM";
    case 0xAA64: return "ARM64";
    default: return "unknown";
    }
}

static const char *subsystem_name(uint16_t s) {
    switch (s) {
    case 2: return "Windows GUI";
    case 3: return "Windows console";
    case 1: return "native";
    case 9: return "Windows CE GUI";
    case 10: return "EFI application";
    default: return "unknown";
    }
}

char *mh_pe_structure_json(const mh_pe *pe) {
    if (!pe) return NULL;
    /* Import/export walking records anomalies on the handle; the parse
     * state is logically mutable even though callers see a const API.
     * The walk-time anomalies belong in THIS output, but the handle must
     * not accumulate them: two calls return identical JSON (MH1-CORE-003). */
    mh_pe *mpe = (mh_pe *)pe;
    size_t saved_anomalies = mpe->n_anomalies;
    size_t saved_dropped = mpe->n_anomalies_dropped;
    uint64_t drop_dlls = 0, drop_funcs = 0, drop_exports = 0;
    jbuf j;
    jbuf_init(&j);
    jbuf_ch(&j, '{');

    jbuf_put(&j, "\"format\":\"PE\",");
    jbuf_put(&j, "\"pe32plus\":"); jbuf_put(&j, pe->magic == 0x20B ? "true" : "false");
    jbuf_put(&j, ",\"machine\":\""); jbuf_escaped(&j, machine_name(pe->machine));
    jbuf_put(&j, "\",\"machine_raw\":"); jbuf_hex(&j, pe->machine);
    jbuf_put(&j, ",\"file_size\":"); jbuf_u64(&j, pe->size);

    jbuf_put(&j, ",\"dos_header\":{\"e_lfanew\":"); jbuf_hex(&j, pe->pe_off);
    jbuf_put(&j, "},\"coff_header\":{");
    jbuf_put(&j, "\"timestamp\":"); jbuf_u64(&j, pe->timedate);
    jbuf_put(&j, ",\"number_of_sections\":"); jbuf_u64(&j, pe->n_sections);
    jbuf_put(&j, ",\"characteristics\":"); jbuf_hex(&j, pe->coff_flags);
    jbuf_put(&j, ",\"is_dll\":"); jbuf_put(&j, (pe->coff_flags & 0x2000) ? "true" : "false");
    jbuf_put(&j, ",\"is_executable\":"); jbuf_put(&j, (pe->coff_flags & 0x0002) ? "true" : "false");
    jbuf_put(&j, "},\"optional_header\":{");
    jbuf_put(&j, "\"magic\":"); jbuf_hex(&j, pe->magic);
    jbuf_put(&j, ",\"entry_point_rva\":"); jbuf_hex(&j, pe->entry_rva);
    jbuf_put(&j, ",\"image_base\":"); jbuf_hex(&j, pe->image_base);
    jbuf_put(&j, ",\"section_alignment\":"); jbuf_hex(&j, pe->section_align);
    jbuf_put(&j, ",\"file_alignment\":"); jbuf_hex(&j, pe->file_align);
    jbuf_put(&j, ",\"subsystem\":\""); jbuf_escaped(&j, subsystem_name(pe->subsystem));
    jbuf_put(&j, "\",\"subsystem_raw\":"); jbuf_u64(&j, pe->subsystem);
    jbuf_put(&j, ",\"size_of_image\":"); jbuf_hex(&j, pe->size_of_image);
    jbuf_put(&j, ",\"size_of_headers\":"); jbuf_hex(&j, pe->size_of_headers);
    jbuf_put(&j, "}");

    jbuf_put(&j, ",\"data_directories\":[");
    for (uint32_t i = 0; i < pe->n_dirs; i++) {
        if (i) jbuf_ch(&j, ',');
        jbuf_put(&j, "{\"name\":\""); jbuf_put(&j, DIR_NAMES[i]);
        jbuf_put(&j, "\",\"rva\":"); jbuf_hex(&j, pe->dirs[i].rva);
        jbuf_put(&j, ",\"size\":"); jbuf_u64(&j, pe->dirs[i].size);
        jbuf_ch(&j, '}');
    }
    jbuf_put(&j, "]");

    jbuf_put(&j, ",\"sections\":[");
    for (uint32_t i = 0; i < pe->n_sections_parsed; i++) {
        const mh_section *s = &pe->sections[i];
        if (i) jbuf_ch(&j, ',');
        jbuf_put(&j, "{\"name\":\""); jbuf_escaped(&j, s->name);
        jbuf_put(&j, "\",\"virtual_address\":"); jbuf_hex(&j, s->vaddr);
        jbuf_put(&j, ",\"virtual_size\":"); jbuf_hex(&j, s->vsize);
        jbuf_put(&j, ",\"raw_offset\":"); jbuf_hex(&j, s->raw_ptr);
        jbuf_put(&j, ",\"raw_size\":"); jbuf_hex(&j, s->raw_size);
        jbuf_put(&j, ",\"characteristics\":"); jbuf_hex(&j, s->characteristics);
        jbuf_put(&j, ",\"permissions\":\"");
        jbuf_ch(&j, (s->characteristics & 0x40000000) ? 'r' : '-');
        jbuf_ch(&j, (s->characteristics & 0x80000000) ? 'w' : '-');
        jbuf_ch(&j, (s->characteristics & 0x20000000) ? 'x' : '-');
        jbuf_put(&j, "\",\"entropy\":"); jbuf_f64(&j, s->entropy);
        jbuf_ch(&j, '}');
    }
    jbuf_put(&j, "]");

    jbuf_ch(&j, ',');
    json_imports(mpe, &j, 1, "imports", false, &drop_dlls, &drop_funcs);
    jbuf_ch(&j, ',');
    json_imports(mpe, &j, 13, "delay_imports", true, &drop_dlls, &drop_funcs);
    jbuf_ch(&j, ',');
    json_exports(mpe, &j, &drop_exports);
    jbuf_ch(&j, ',');
    json_indicators(mpe, &j);

    jbuf_put(&j, ",\"output\":{\"budget_bytes\":");
    jbuf_u64(&j, mpe->json_budget ? mpe->json_budget : MH_JSON_BUDGET_DEFAULT);
    jbuf_put(&j, ",\"truncated\":");
    jbuf_put(&j, (drop_dlls || drop_funcs || drop_exports) ? "true" : "false");
    jbuf_put(&j, ",\"dropped_import_dlls\":"); jbuf_u64(&j, drop_dlls);
    jbuf_put(&j, ",\"dropped_import_functions\":"); jbuf_u64(&j, drop_funcs);
    jbuf_put(&j, ",\"dropped_exports\":"); jbuf_u64(&j, drop_exports);
    jbuf_ch(&j, '}');

    jbuf_put(&j, ",\"anomalies\":[");
    for (size_t i = 0; i < pe->n_anomalies; i++) {
        const mh_anomaly *a = &pe->anomalies[i];
        if (i) jbuf_ch(&j, ',');
        jbuf_put(&j, "{\"offset\":"); jbuf_hex(&j, a->offset);
        jbuf_put(&j, ",\"severity\":\""); jbuf_put(&j, a->severity);
        jbuf_put(&j, "\",\"message\":\""); jbuf_escaped(&j, a->message);
        jbuf_put(&j, "\"}");
    }
    jbuf_put(&j, "],\"anomalies_dropped\":");
    jbuf_u64(&j, mpe->n_anomalies_dropped);
    jbuf_ch(&j, '}');
    /* Restore the handle: JSON-time anomalies are reported in this
     * output only, never accumulated across calls. */
    mpe->n_anomalies = saved_anomalies;
    mpe->n_anomalies_dropped = saved_dropped;
    return jbuf_steal(&j);
}

char *mh_pe_entropy_json(const mh_pe *pe) {
    if (!pe) return NULL;
    jbuf j;
    jbuf_init(&j);
    jbuf_put(&j, "{\"file_entropy\":");
    jbuf_f64(&j, region_entropy(pe->image, pe->size));
    jbuf_put(&j, ",\"explanation\":\"High entropy is an indicator consistent with packing, encryption or compression. It is not proof of packing or maliciousness.\",\"sections\":[");
    for (uint32_t i = 0; i < pe->n_sections_parsed; i++) {
        if (i) jbuf_ch(&j, ',');
        jbuf_put(&j, "{\"name\":\""); jbuf_escaped(&j, pe->sections[i].name);
        jbuf_put(&j, "\",\"entropy\":"); jbuf_f64(&j, pe->sections[i].entropy);
        jbuf_ch(&j, '}');
    }
    jbuf_put(&j, "]}");
    return jbuf_steal(&j);
}
