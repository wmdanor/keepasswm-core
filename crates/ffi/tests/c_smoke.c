#include "keepasswm_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int assert_contains(const uint8_t *buf, size_t len, const char *needle) {
    size_t needle_len = strlen(needle);
    if (needle_len == 0 || len < needle_len) {
        return 0;
    }
    for (size_t i = 0; i <= len - needle_len; ++i) {
        if (memcmp(buf + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

int main(void) {
    uint8_t *out_ptr = NULL;
    size_t out_len = 0;

    /* 0. Header ABI constants */
    if (KPWM_STATUS_OK != 0 || KPWM_STATUS_BAD_INPUT != 1 || KPWM_STATUS_UNKNOWN_OP != 2 ||
        KPWM_STATUS_INTERNAL_ERROR != 3 || KPWM_MAX_INPUT_BYTES != (size_t)16777216) {
        fprintf(stderr, "header ABI constants mismatch\n");
        return 1;
    }

    /* 1. kpwm_core_version */
    kpwm_status_t status = kpwm_core_version(&out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "kpwm_core_version failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"core.ping\"") ||
        !assert_contains(out_ptr, out_len, "\"merge.plan\"")) {
        fprintf(stderr, "kpwm_core_version missing expected operations\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after version\n");
        return 1;
    }

    /* 2. kpwm_core_call with valid core.ping */
    const char *req = "{\"op\":\"core.ping\",\"rules\":1,\"input\":{\"message\":\"c99-ok\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call((const uint8_t *)req, strlen(req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "kpwm_core_call failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"c99-ok\"")) {
        fprintf(stderr, "kpwm_core_call response missing echoed message\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after call\n");
        return 1;
    }

    /* 2b. kpwm_core_call with valid merge.plan (live entry + deletion tombstone) */
    const char *merge_req =
        "{\"op\":\"merge.plan\",\"rules\":1,\"input\":{"
        "\"limits_local\":{\"history_max_items\":10,\"history_max_size\":-1},"
        "\"limits_remote\":{\"history_max_items\":10,\"history_max_size\":-1},"
        "\"entries\":[{\"id\":\"00112233445566778899aabbccddeeff\","
        "\"local\":{\"current\":{\"time\":1766700100,"
        "\"digest\":\"1111111111111111111111111111111111111111111111111111111111111111\","
        "\"size\":50},\"history\":[]},"
        "\"remote\":null}],"
        "\"deleted_local\":[],"
        "\"deleted_remote\":[{\"id\":\"00112233445566778899aabbccddeeff\",\"time\":1766700200}]"
        "}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call((const uint8_t *)merge_req, strlen(merge_req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "kpwm_core_call merge.plan failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"merge.plan\"") ||
        !assert_contains(out_ptr, out_len, "\"deleted\":[{\"id\":\"00112233445566778899aabbccddeeff\",\"time\":1766700200}]") ||
        !assert_contains(out_ptr, out_len, "\"local_changed\":true") ||
        !assert_contains(out_ptr, out_len, "\"remote_changed\":false")) {
        fprintf(stderr, "kpwm_core_call merge.plan response mismatch\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after merge.plan\n");
        return 1;
    }

    /* 2c. kpwm_core_call rejects merge.plan nested positional array */
    const char *merge_bad =
        "{\"op\":\"merge.plan\",\"rules\":1,\"input\":{"
        "\"limits_local\":[10,-1],"
        "\"limits_remote\":{\"history_max_items\":10,\"history_max_size\":-1},"
        "\"entries\":[],\"deleted_local\":[],\"deleted_remote\":[]}}";
    out_ptr = NULL;
    out_len = 321;
    status = kpwm_core_call((const uint8_t *)merge_bad, strlen(merge_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call merge.plan bad input check failed: status=%d\n", status);
        return 1;
    }

    /* 3. kpwm_core_call rejects NULL input cleanly */
    out_ptr = NULL;
    out_len = 123;
    status = kpwm_core_call(NULL, 4, &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call NULL input check failed: status=%d\n", status);
        return 1;
    }

    /* 4. kpwm_core_call rejects oversized length before reading memory */
    out_ptr = NULL;
    out_len = 456;
    status = kpwm_core_call((const uint8_t *)req, KPWM_MAX_INPUT_BYTES + 1, &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call oversized input check failed: status=%d\n", status);
        return 1;
    }

    /* 5. kpwm_core_call rejects positional JSON arrays */
    const char *array_req = "[\"core.ping\",1,{\"message\":\"hi\"}]";
    out_ptr = NULL;
    out_len = 789;
    status = kpwm_core_call((const uint8_t *)array_req, strlen(array_req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call JSON array check failed: status=%d\n", status);
        return 1;
    }

    /* 6. kpwm_core_call rejects unknown op cleanly */
    const char *unknown_req = "{\"op\":\"does.not.exist\",\"rules\":1,\"input\":{}}";
    status = kpwm_core_call((const uint8_t *)unknown_req, strlen(unknown_req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_UNKNOWN_OP || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call unknown op check failed: status=%d\n", status);
        return 1;
    }

    /* 7. kpwm_core_free(NULL, 0) is a safe no-op */
    if (kpwm_core_free(NULL, 0) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free(NULL, 0) failed\n");
        return 1;
    }

    printf("C/C++ FFI smoke test passed.\n");
    return 0;
}
