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

int main(void) {
    test_min_pe32();
    test_not_pe();
    test_truncated();
    test_tiny_and_empty();
    test_section_table_cutoff();

    if (failures == 0) {
        printf("all pe_parse tests passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}
