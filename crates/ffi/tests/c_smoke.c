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
        !assert_contains(out_ptr, out_len, "\"merge.plan\"") ||
        !assert_contains(out_ptr, out_len, "\"merge.plan_metadata\"") ||
        !assert_contains(out_ptr, out_len, "\"sync.encode_client_request\"") ||
        !assert_contains(out_ptr, out_len, "\"sync.decode_server_payload\"") ||
        !assert_contains(out_ptr, out_len, "\"sync.decode_server_frame\"") ||
        !assert_contains(out_ptr, out_len, "\"sync.validate_vault_name\"") ||
        !assert_contains(out_ptr, out_len, "\"sync.validate_kdbx_header\"") ||
        !assert_contains(out_ptr, out_len, "\"release_verify.verify_metadata\"") ||
        !assert_contains(out_ptr, out_len, "\"release_verify.verify_root_chain\"") ||
        !assert_contains(out_ptr, out_len, "\"release_verify.verify_artifact\"") ||
        !assert_contains(out_ptr, out_len, "\"release_verify.pinned_anchor\"")) {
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

    /* 8. sync.encode_client_request with u64::MAX RequestId */
    const char *sync_encode_req =
        "{\"op\":\"sync.encode_client_request\",\"rules\":1,\"input\":{"
        "\"op\":\"ping\",\"id\":\"18446744073709551615\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_encode_req, strlen(sync_encode_req), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "sync.encode_client_request failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"ok\":true") ||
        !assert_contains(out_ptr, out_len, "\"frame_b64\":\"AAAADQj///////////8BGgA=\"")) {
        fprintf(stderr, "sync.encode_client_request response mismatch\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after sync.encode_client_request\n");
        return 1;
    }

    /* 9. sync.decode_server_payload (hello_ok_with_features vector) */
    const char *sync_decode_payload_req =
        "{\"op\":\"sync.decode_server_payload\",\"rules\":1,\"input\":{"
        "\"payload_b64\":\"CAESPggBEhVrZWVwYXNzd20tc3luY2QvMC4xLjAYgICAICIJc3Vic2NyaWJlIgphdG9taWMtcHV0IgdiYWNrdXBz\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_decode_payload_req,
        strlen(sync_decode_payload_req),
        &out_ptr,
        &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "sync.decode_server_payload failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"ok\":true") ||
        !assert_contains(out_ptr, out_len, "\"kind\":\"hello_ok\"") ||
        !assert_contains(out_ptr, out_len, "\"max_vault_bytes\":\"67108864\"")) {
        fprintf(stderr, "sync.decode_server_payload response mismatch\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after sync.decode_server_payload\n");
        return 1;
    }

    /* 10. sync.decode_server_frame (error_conflict_present vector + oversized prefix rejection) */
    const char *sync_decode_frame_req =
        "{\"op\":\"sync.decode_server_frame\",\"rules\":1,\"input\":{"
        "\"frame_b64\":\"AAAASggPOkYIBxITdmF1bHQgaGFzaCBtaXNtYXRjaBotCAESIBERERERERERERERERERERERERERERERERERERERERERGIBAINTrtsoG\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_decode_frame_req,
        strlen(sync_decode_frame_req),
        &out_ptr,
        &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "sync.decode_server_frame failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"ok\":true") ||
        !assert_contains(out_ptr, out_len, "\"kind\":\"error\"") ||
        !assert_contains(out_ptr, out_len, "\"code\":\"conflict\"") ||
        !assert_contains(out_ptr, out_len, "\"exists\":true")) {
        fprintf(stderr, "sync.decode_server_frame response mismatch\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after sync.decode_server_frame\n");
        return 1;
    }

    const char *sync_oversized_frame_req =
        "{\"op\":\"sync.decode_server_frame\",\"rules\":1,\"input\":{\"frame_b64\":\"AABAAQ==\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_oversized_frame_req,
        strlen(sync_oversized_frame_req),
        &out_ptr,
        &out_len);
    if (status != KPWM_STATUS_OK || out_ptr == NULL || out_len == 0) {
        fprintf(stderr, "sync.decode_server_frame oversized prefix failed: status=%d\n", status);
        return 1;
    }
    if (!assert_contains(out_ptr, out_len, "\"ok\":false") ||
        !assert_contains(out_ptr, out_len, "\"error\":\"header_too_large\"")) {
        fprintf(stderr, "sync.decode_server_frame oversized prefix mismatch\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    if (kpwm_core_free(out_ptr, out_len) != KPWM_STATUS_OK) {
        fprintf(stderr, "kpwm_core_free failed after oversized frame\n");
        return 1;
    }

    /* 11. sync.validate_vault_name (valid & traversal rejected) */
    const char *sync_vault_ok =
        "{\"op\":\"sync.validate_vault_name\",\"rules\":1,\"input\":{\"vault\":\"personal.kdbx\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_vault_ok, strlen(sync_vault_ok), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"valid\":true") ||
        !assert_contains(out_ptr, out_len, "\"error\":null")) {
        fprintf(stderr, "sync.validate_vault_name valid check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *sync_vault_bad =
        "{\"op\":\"sync.validate_vault_name\",\"rules\":1,\"input\":{\"vault\":\"../secret.kdbx\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_vault_bad, strlen(sync_vault_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"valid\":false") ||
        !assert_contains(out_ptr, out_len, "\"error\":\"invalid_vault_name\"")) {
        fprintf(stderr, "sync.validate_vault_name invalid check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    /* 12. sync.validate_kdbx_header (valid KDBX 4, invalid KDB 1, invalid base64) */
    const char *sync_kdbx_ok =
        "{\"op\":\"sync.validate_kdbx_header\",\"rules\":1,\"input\":{\"header_b64\":\"A9mimmf7S7UAAAQA\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_kdbx_ok, strlen(sync_kdbx_ok), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"valid\":true")) {
        fprintf(stderr, "sync.validate_kdbx_header valid check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *sync_kdbx_bad =
        "{\"op\":\"sync.validate_kdbx_header\",\"rules\":1,\"input\":{\"header_b64\":\"A9mimmX7S7UAAAEA\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)sync_kdbx_bad, strlen(sync_kdbx_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"valid\":false")) {
        fprintf(stderr, "sync.validate_kdbx_header invalid check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *sync_bad_b64 =
        "{\"op\":\"sync.validate_kdbx_header\",\"rules\":1,\"input\":{\"header_b64\":\"not-base64!!!\"}}";
    out_ptr = NULL;
    out_len = 123;
    status = kpwm_core_call(
        (const uint8_t *)sync_bad_b64, strlen(sync_bad_b64), &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "sync.validate_kdbx_header bad base64 check failed: status=%d\n", status);
        return 1;
    }

    /* 13. release_verify.verify_artifact (valid match & length mismatch) */
    const char *rv_ok =
        "{\"op\":\"release_verify.verify_artifact\",\"rules\":1,\"input\":{"
        "\"expected_length\":\"4096\","
        "\"expected_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"actual_length\":\"4096\","
        "\"actual_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call((const uint8_t *)rv_ok, strlen(rv_ok), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"ok\":true")) {
        fprintf(stderr, "release_verify.verify_artifact valid check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *rv_bad =
        "{\"op\":\"release_verify.verify_artifact\",\"rules\":1,\"input\":{"
        "\"expected_length\":\"4096\","
        "\"expected_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"actual_length\":\"4095\","
        "\"actual_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call((const uint8_t *)rv_bad, strlen(rv_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"ok\":false") ||
        !assert_contains(out_ptr, out_len, "\"artifact_length_mismatch\"")) {
        fprintf(stderr, "release_verify.verify_artifact mismatch check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    /* 14. release_verify.verify_metadata error returns structured next_state field */
    const char *rv_meta_bad =
        "{\"op\":\"release_verify.verify_metadata\",\"rules\":1,\"input\":{"
        "\"now_utc\":\"1800000000\",\"channel\":\"stable\","
        "\"embedded_genesis_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"embedded_root_json\":\"{bad\",\"cached_state\":null,\"fetched_root_updates\":[],"
        "\"fetched_timestamp_json\":\"{}\",\"fetched_snapshot_json\":null,\"fetched_targets_json\":null,"
        "\"expected_target\":{\"target_path\":\"stable/keepasswm-desktop/2.8.0-wm.12/app.AppImage\","
        "\"repo\":\"keepasswm-desktop\",\"platform\":\"linux-x86_64\",\"artifact_kind\":\"appimage\","
        "\"installed_version\":\"2.8.0-wm.11\",\"installed_monotonic_build\":\"41\","
        "\"allow_same_version\":false,\"android_package_id\":null,\"installed_android_version_code\":null}}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)rv_meta_bad, strlen(rv_meta_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"ok\":false") ||
        !assert_contains(out_ptr, out_len, "\"error\":\"malformed_json\"") ||
        !assert_contains(out_ptr, out_len, "\"next_state\":null")) {
        fprintf(stderr, "release_verify.verify_metadata error check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    /* 15. release_verify.pinned_anchor (stable, preview, and invalid channel) */
    const char *rv_anchor_stable =
        "{\"op\":\"release_verify.pinned_anchor\",\"rules\":1,\"input\":{\"channel\":\"stable\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)rv_anchor_stable, strlen(rv_anchor_stable), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"channel\":\"stable\"") ||
        !assert_contains(
            out_ptr,
            out_len,
            "\"genesis_sha256\":\"95a2dc25e69f0c3627c9714ff7a654042e66ec5fa25c68b3f8791e32a1ca8696\"") ||
        !assert_contains(out_ptr, out_len, "\"root_json\":\"")) {
        fprintf(stderr, "release_verify.pinned_anchor stable check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *rv_anchor_preview =
        "{\"op\":\"release_verify.pinned_anchor\",\"rules\":1,\"input\":{\"channel\":\"preview\"}}";
    out_ptr = NULL;
    out_len = 0;
    status = kpwm_core_call(
        (const uint8_t *)rv_anchor_preview, strlen(rv_anchor_preview), &out_ptr, &out_len);
    if (status != KPWM_STATUS_OK || !assert_contains(out_ptr, out_len, "\"channel\":\"preview\"") ||
        !assert_contains(
            out_ptr,
            out_len,
            "\"genesis_sha256\":\"cd0397d7c59b32cab1ba32600bf0a02b5bad2f5f0656bbf29010f6a57395c1e3\"") ||
        !assert_contains(out_ptr, out_len, "\"root_json\":\"")) {
        fprintf(stderr, "release_verify.pinned_anchor preview check failed\n");
        (void)kpwm_core_free(out_ptr, out_len);
        return 1;
    }
    (void)kpwm_core_free(out_ptr, out_len);

    const char *rv_anchor_bad =
        "{\"op\":\"release_verify.pinned_anchor\",\"rules\":1,\"input\":{\"channel\":\"nightly\"}}";
    out_ptr = NULL;
    out_len = 123;
    status = kpwm_core_call(
        (const uint8_t *)rv_anchor_bad, strlen(rv_anchor_bad), &out_ptr, &out_len);
    if (status != KPWM_STATUS_BAD_INPUT || out_ptr != NULL || out_len != 0) {
        fprintf(stderr, "release_verify.pinned_anchor bad channel check failed: status=%d\n", status);
        return 1;
    }

    printf("C/C++ FFI smoke test passed.\n");
    return 0;
}
