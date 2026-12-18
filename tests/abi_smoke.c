/* 只用 C 编译器验证公开 ABI。 */
#include "qsigntcore/qsigntcore.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg)                          \
    do {                                          \
        if (!(cond)) {                            \
            fprintf(stderr, "FAIL: %s\n", (msg)); \
            failures++;                           \
        }                                         \
    } while (0)

int main(void) {
    const char *ver = qsignt_core_version();
    CHECK(ver != NULL && ver[0] != '\0', "core version");
    CHECK(QSIGNTCORE_ABI_VERSION == 1, "abi version macro");
    CHECK(QSIGNTCORE_MAX_HEX_LEN == 512, "max hex len");

    qsignt_options opt;
    qsignt_options_init(&opt);
    CHECK(opt.struct_size == sizeof(opt), "options struct_size");
    CHECK(opt.version_dir == NULL, "options version_dir default");
    CHECK(opt.send_extra == 0, "options send_extra default");
    CHECK(opt.preload_deps == 1, "options preload_deps default");
    CHECK(opt.restore_cwd == 0, "options restore_cwd default");

    CHECK(qsignt_manifest_name(NULL) != NULL && qsignt_manifest_name(NULL)[0] == '\0',
          "null manifest getter");
    CHECK(qsignt_manifest_version(NULL)[0] == '\0', "null manifest version");
    CHECK(qsignt_manifest_offset(NULL) == 0, "null manifest offset");
    CHECK(qsignt_call_count(NULL) == 0, "null call_count");
    qsignt_destroy(NULL);

    {
        unsigned char raw[4] = {0};
        size_t n = 0;
        CHECK(qsignt_hex_decode(NULL, raw, sizeof raw, &n) == QSIGNT_ERR_INVALID_ARG,
              "hex decode null");
        CHECK(qsignt_hex_decode("zz", raw, sizeof raw, &n) == QSIGNT_ERR_INVALID_ARG,
              "hex decode invalid");
        CHECK(qsignt_hex_decode("4a4B", raw, sizeof raw, &n) == QSIGNT_OK && n == 2 &&
                  raw[0] == 0x4a && raw[1] == 0x4b,
              "hex decode roundtrip");
        CHECK(qsignt_hex_decode("abc", raw, sizeof raw, &n) == QSIGNT_OK && n == 1 &&
                  raw[0] == 0xab,
              "hex decode odd tail");
        CHECK(qsignt_hex_decode("00112233", raw, 2, &n) == QSIGNT_ERR_BUFFER_TOO_SMALL && n == 4,
              "hex decode small buffer");
    }

    {
        qsignt_signer *h = NULL;
        char err[256];
        memset(err, 0xAA, sizeof err);

        int rc = qsignt_create(NULL, &h, err, sizeof err);
        CHECK(rc == QSIGNT_ERR_INVALID_ARG, "create null options");
        CHECK(h == NULL, "create null options handle");
        CHECK(memchr(err, '\0', sizeof err) != NULL, "error buffer terminated");

        qsignt_options_init(&opt);
        opt.version_dir = "qsigntcore-does-not-exist";
        rc = qsignt_create(&opt, &h, err, sizeof err);
        CHECK(rc == QSIGNT_ERR_MANIFEST, "create missing manifest");
        CHECK(h == NULL, "create missing manifest handle");
        CHECK(err[0] != '\0' && memchr(err, '\0', sizeof err) != NULL,
              "missing manifest error text");
    }

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("qsigntcore abi smoke ok\n");
    return 0;
}
