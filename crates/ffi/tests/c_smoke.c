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

    /* 1. kpwm_core_version */
    kpwm_status_t status = kpwm_core_version(&out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "kpwm_core_version failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"core.ping\"")) {
        fprintf(stderr, "kpwm_core_version missing core.ping\n");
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

    /* 3. kpwm_core_call rejects NULL input cleanly */
    out_ptr = NULL;
    out_len = 123;
    status = kpwm_core_call(NULL, 4, &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call NULL input check failed: status=%d\n", status);
        return 1;
    }

    /* 4. kpwm_core_call rejects unknown op cleanly */
    const char *unknown_req = "{\"op\":\"does.not.exist\",\"rules\":1,\"input\":{}}";
    status = kpwm_core_call((const uint8_t *)unknown_req, strlen(unknown_req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_UNKNOWN_OP || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "kpwm_core_call unknown op check failed: status=%d\n", status);
        return 1;
    }

    /* 5. kpwm_core_free(NULL, 0) is a safe no-op */
    if (kpwm_core_free(NULL, 0) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free(NULL, 0) failed\n");
        return 1;
    }

    printf("C99 FFI smoke test passed.\n");
    return 0;
}
