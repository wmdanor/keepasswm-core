#![forbid(unsafe_code)]

//! Pure, deterministic wire protocol definitions and strict Protocol Buffers (`proto3`) codec for
//! the `KeePassWM` SSH Sync Protocol v1 (`kpwm-sync-v1`, specified in `rules/sync-protocol.md`
//! and `proto/sync_v1.proto`).
//!
//! This crate performs no filesystem I/O, networking, clock reads, randomness, logging, or
//! global mutable state, and never reflects untrusted input or vault bytes in error displays.

mod codec;
mod error;
mod types;

pub use crate::codec::{
    decode_client_request, decode_client_request_payload, decode_frame_prefix,
    decode_server_message, decode_server_message_payload, encode_client_request,
    encode_client_request_payload, encode_frame_prefix, encode_server_message,
    encode_server_message_payload,
};
pub use crate::error::{ErrorCode, ProtocolError};
pub use crate::types::{
    BodyBytes, ClientRequest, FRAME_PREFIX_LEN, KDBX_PRIMARY_SIGNATURE,
    KDBX_SECONDARY_SIGNATURE_V2, KDBX_SECONDARY_SIGNATURE_V3_V4, MAX_ERROR_MESSAGE_BYTES,
    MAX_FEATURE_NAME_BYTES, MAX_FEATURES, MAX_HEADER_BYTES, MAX_SERVER_VERSION_BYTES,
    MAX_VAULT_BYTES, MAX_VAULT_NAME_BYTES, MIN_KDBX_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION,
    RequestId, ServerMessage, VaultHash, VaultName, VaultStat, validate_kdbx_header,
};
