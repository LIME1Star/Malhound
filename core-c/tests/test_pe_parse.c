#include "../include/malhound.h"
#include "fixtures.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            printf("FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__);        \
            failures++;                                                   \
        }                                                                 \
    } while (0)

static int contains(const char *haystack, const char *needle) {
    return haystack && strstr(haystack, needle) != NULL;
}

static void test_min_pe32(void) {
    size_t n = 0;
    uint8_t *img = mh_fixture_min_pe32(&n);
    CHECK(img != NULL, "fixture built");

    mh_pe *pe = NULL;
    mh_status st = mh_pe_open(img, n, &pe);
    CHECK(st == MH_OK, "opens as MH_OK");
    CHECK(pe != NULL, "handle returned");

    char *json = mh_pe_structure_json(pe);
    CHECK(json != NULL, "structure json returned");
    CHECK(contains(json, "\"machine\":\"x86 (I386)\""), "machine decoded");
    CHECK(contains(json, "\"image_base\":\"0x400000\""), "image base");
    CHECK(contains(json, "\"entry_point_rva\":\"0x1000\""), "entry rva");
    CHECK(contains(json, "\"name\":\".text\""), ".text section");
    CHECK(contains(json, "\"name\":\".idata\""), ".idata section");
    CHECK(contains(json, "\"permissions\":\"r-x\""), ".text perms r-x");
    CHECK(contains(json, "\"dll\":\"KERNEL32.dll\""), "import dll");
    CHECK(contains(json, "\"name\":\"ExitProcess\""), "import function");
    CHECK(contains(json, "\"kind\":\"zeroed_timestamp\""), "zeroed timestamp indicator");
    CHECK(contains(json, "\"subsystem\":\"Windows console\""), "subsystem decoded");

    char *ent = mh_pe_entropy_json(pe);
    CHECK(ent != NULL && contains(ent, "\"file_entropy\""), "entropy json");

    free(img);
    mh_free_string(json);
    mh_free_string(ent);
    mh_pe_free(pe);
}

static void test_not_pe(void) {
    size_t n = 0;
    uint8_t *img = mh_fixture_not_pe(&n);
    mh_pe *pe = NULL;
    mh_status st = mh_pe_open(img, n, &pe);
    CHECK(st == MH_ERR_NOT_PE, "not-a-PE status");
    CHECK(pe != NULL, "partial handle still returned");
    CHECK(mh_pe_anomaly_count(pe) >= 1, "anomaly recorded for bad signature");
    char *json = mh_pe_structure_json(pe);
    CHECK(contains(json, "MZ"), "anomaly mentions MZ");
    mh_free_string(json);
    mh_pe_free(pe);
    free(img);
}

static void test_truncated(void) {
    /* Keep only the first 0x90 bytes: valid MZ + e_lfanew, but the PE
     * signature and COFF header are cut off. */
    size_t n = 0;
    uint8_t *img = mh_fixture_truncated_pe32(0x90, &n);
    mh_pe *pe = NULL;
    mh_status st = mh_pe_open(img, n, &pe);
    CHECK(st == MH_ERR_NOT_PE || st == MH_ERR_TRUNCATED, "truncation status");
    CHECK(pe != NULL, "partial handle");
    CHECK(mh_pe_anomaly_count(pe) >= 1, "truncation anomalies recorded");
    /* The parser must not crash producing JSON from partial state. */
    char *json = mh_pe_structure_json(pe);
    CHECK(json != NULL, "json from truncated input");
    mh_free_string(json);
    mh_pe_free(pe);
    free(img);
}

static void test_tiny_and_empty(void) {
    uint8_t one = 'M';
    mh_pe *pe = NULL;
    mh_status st = mh_pe_open(&one, 1, &pe);
    CHECK(st == MH_ERR_NOT_PE, "1-byte file rejected");
    CHECK(pe != NULL, "partial handle for tiny file");
    mh_pe_free(pe);

    st = mh_pe_open(&one, 0, &pe);
    CHECK(st == MH_ERR_NOT_PE, "0-byte file rejected");
    mh_pe_free(pe);
}

static void test_section_table_cutoff(void) {
    /* Headers complete but section table promised beyond EOF. */
    size_t n = 0;
    uint8_t *img = mh_fixture_truncated_pe32(0x180, &n);
    mh_pe *pe = NULL;
    mh_status st = mh_pe_open(img, n, &pe);
    CHECK(st == MH_OK, "headers ok");
    char *json = mh_pe_structure_json(pe);
    CHECK(contains(json, "truncated"), "section truncation reported");
    mh_free_string(json);
    mh_pe_free(pe);
    free(img);
}

static void test_optional_header_size_validated(void) {
    /* MH1-CORE-001: SizeOfOptionalHeader = 2 must not let fields be
     * read from what is really the section table. */
    size_t n = 0;
    uint8_t *img = mh_fixture_min_pe32(&n);
    img[0x94] = 2; img[0x95] = 0;   /* opt_size = 2 */
    mh_pe *pe = NULL;
    CHECK(mh_pe_open(img, n, &pe) == MH_OK, "opens");
    char *json = mh_pe_structure_json(pe);
    CHECK(contains(json, "SizeOfOptionalHeader"),
          "size violation anomaly present");
    CHECK(contains(json, "\"entry_point_rva\":\"0x0\""),
          "fields unavailable, not parsed from out-of-header bytes");
    mh_free_string(json);
    mh_pe_free(pe);
    free(img);
}

static void test_structure_json_idempotent(void) {
    /* MH1-CORE-003: the JSON walk used to append duplicate anomalies on
     * every call; two calls must return byte-identical output. */
    size_t n = 0;
    uint8_t *img = mh_fixture_min_pe32(&n);
    /* import dir rva unmappable -> the walk records an anomaly */
    img[0x98 + 96 + 8] = 0xF0; img[0x98 + 96 + 9] = 0x2F;
    mh_pe *pe = NULL;
    CHECK(mh_pe_open(img, n, &pe) == MH_OK, "opens");
    char *a = mh_pe_structure_json(pe);
    size_t n1 = mh_pe_anomaly_count(pe);
    char *b = mh_pe_structure_json(pe);
    size_t n2 = mh_pe_anomaly_count(pe);
    CHECK(n1 == n2, "anomaly count stable across calls");
    CHECK(strcmp(a, b) == 0, "two calls byte-identical");
    mh_free_string(a);
    mh_free_string(b);
    mh_pe_free(pe);
    free(img);
}

static void test_output_budget(void) {
    /* MH1-CORE-002: a tiny budget stops item emission, keeps the JSON
     * valid and reports truncation with dropped counts. */
    size_t n = 0;
    uint8_t *img = mh_fixture_min_pe32(&n);
    mh_pe *pe = NULL;
    CHECK(mh_pe_open(img, n, &pe) == MH_OK, "opens");
    mh_pe_set_output_budget(pe, 600);
    char *json = mh_pe_structure_json(pe);
    CHECK(contains(json, "\"truncated\":true"), "truncation flagged");
    CHECK(contains(json, "\"dropped_import_dlls\":1"),
          "dropped import counted");
    /* The budget gates the amplification-prone producers (imports,
     * exports); the fixed header/section part is separately bounded by
     * the parse caps (16 dirs, 96 sections) and lands above 600 here. */
    CHECK(strlen(json) < 600 + 4096, "output stays near the budget");
    /* restore default: no truncation */
    mh_pe_set_output_budget(pe, 0);
    char *full = mh_pe_structure_json(pe);
    CHECK(contains(full, "\"truncated\":false"), "default budget clean");
    CHECK(contains(full, "KERNEL32.dll"), "imports present at default");
    mh_free_string(json);
    mh_free_string(full);
    mh_pe_free(pe);
    free(img);
}

int main(void) {
    test_min_pe32();
    test_not_pe();
    test_truncated();
    test_tiny_and_empty();
    test_section_table_cutoff();
    test_optional_header_size_validated();
    test_structure_json_idempotent();
    test_output_budget();

    if (failures == 0) {
        printf("all pe_parse tests passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}
