#ifndef KEEPASSWM_CORE_H
#define KEEPASSWM_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Status code returned by every keepasswm_core FFI function.
 *
 * Callers MUST treat any value other than KPWM_STATUS_OK as a failure,
 * make no state changes, and surface an error.
 */
typedef int32_t kpwm_status_t;

#define KPWM_STATUS_OK ((kpwm_status_t)0)
#define KPWM_STATUS_BAD_INPUT ((kpwm_status_t)1)
#define KPWM_STATUS_UNKNOWN_OP ((kpwm_status_t)2)
#define KPWM_STATUS_INTERNAL_ERROR ((kpwm_status_t)3)

/**
 * Maximum accepted UTF-8 JSON request size in bytes (16 MiB).
 * Requests larger than this limit are rejected with KPWM_STATUS_BAD_INPUT
 * before reading the input buffer.
 */
#define KPWM_MAX_INPUT_BYTES ((size_t)16777216)

/**
 * Execute a core operation with a UTF-8 JSON request and return a UTF-8 JSON response.
 *
 * Supported v1 operations (`rules: 1`, also discoverable via kpwm_core_version()):
 *   - "core.ping"                  : Echo smoke test
 *   - "merge.plan"                 : Entry/history/tombstone database merge planner
 *   - "merge.plan_metadata"        : Vault custom data/icon/group/master-key/metadata merge planner
 *   - "sync.encode_client_request" : Encode a kpwm-sync-v1 ClientRequest to base64 framed Protobuf
 *   - "sync.decode_server_payload" : Decode a base64 unframed kpwm-sync-v1 ServerFrame payload
 *   - "sync.decode_server_frame"   : Decode a base64 length-prefixed kpwm-sync-v1 ServerFrame
 *   - "sync.validate_vault_name"   : Validate a kpwm-sync-v1 flat .kdbx vault filename
 *   - "sync.validate_kdbx_header"  : Validate leading KDBX binary magic header bytes (base64)
 *   - "release_verify.verify_metadata"   : TUF v1.0.37 dual-family PQ release metadata verifier
 *   - "release_verify.verify_root_chain" : Sequential TUF Root rotation chain verifier
 *   - "release_verify.verify_artifact"   : Constant-time artifact length + SHA-256 verifier
 *   - "release_verify.pinned_anchor"     : Read-only compiled-in TUF genesis trust anchor lookup
 *
 * For all sync.* and release_verify.* operations, 64-bit integers (u64/i64) are passed and
 * returned as canonical base-10 ASCII strings to preserve exact precision across all JSON
 * runtimes, binary buffers use strict RFC 4648 standard Base64, and SHA-256 digests use
 * 64-char lowercase ASCII hex.
 *
 * Persistence contract for "release_verify.verify_metadata":
 *   On KPWM_STATUS_OK, the JSON output carries either:
 *     - "ok": true, "status": "verified" | "up_to_date" | "manual_update_required",
 *       and a non-null "next_state" object; OR
 *     - "ok": false, "error": "<static_code>", and "next_state": <object or null>.
 *   Whenever "next_state" is non-null (including on "up_to_date", "manual_update_required",
 *   and "ok": false errors after a completed TUF persist point), callers MUST atomically
 *   persist "next_state" to local disk before surfacing the result so verified root
 *   revocations and anti-rollback metadata version floors are never lost.
 *
 * Parameters:
 *   input_ptr - Pointer to UTF-8 JSON request bytes (must be non-NULL).
 *   input_len - Length of input_ptr in bytes (must be in 1..=KPWM_MAX_INPUT_BYTES).
 *   out_ptr   - Receives pointer to a Rust-allocated UTF-8 JSON response buffer on
 *               KPWM_STATUS_OK, or NULL on any error (must be non-NULL and aligned).
 *   out_len   - Receives byte length of *out_ptr on KPWM_STATUS_OK, or 0 on any error
 *               (must be non-NULL and aligned).
 *
 * Ownership:
 *   The returned buffer is NOT guaranteed to be NUL-terminated. On KPWM_STATUS_OK,
 *   the caller owns (*out_ptr, *out_len) and MUST free it exactly once by calling
 *   kpwm_core_free(*out_ptr, *out_len).
 *
 * Thread safety:
 *   Calls are stateless and safe to invoke concurrently from any thread.
 *   The library never calls back into the host application.
 */
kpwm_status_t kpwm_core_call(
    const uint8_t *input_ptr,
    size_t input_len,
    uint8_t **out_ptr,
    size_t *out_len
);

/**
 * Free a buffer returned by kpwm_core_call() or kpwm_core_version().
 *
 * Passing (NULL, 0) is a safe no-op returning KPWM_STATUS_OK.
 * Passing (NULL, non-zero) or (non-NULL, 0) returns KPWM_STATUS_BAD_INPUT.
 *
 * Safety contract:
 *   Callers MUST pass the exact (ptr, len) pair returned by kpwm_core_call()
 *   or kpwm_core_version() and MUST NOT free the same buffer more than once.
 */
kpwm_status_t kpwm_core_free(uint8_t *ptr, size_t len);

/**
 * Return library version metadata and supported operations as a UTF-8 JSON object.
 *
 * Parameters:
 *   out_ptr - Receives pointer to a Rust-allocated UTF-8 JSON buffer on KPWM_STATUS_OK,
 *             or NULL on any error (must be non-NULL and aligned).
 *   out_len - Receives byte length of *out_ptr on KPWM_STATUS_OK, or 0 on any error
 *             (must be non-NULL and aligned).
 *
 * Ownership:
 *   On KPWM_STATUS_OK, the caller MUST free (*out_ptr, *out_len) exactly once with
 *   kpwm_core_free(*out_ptr, *out_len).
 */
kpwm_status_t kpwm_core_version(uint8_t **out_ptr, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KEEPASSWM_CORE_H */
