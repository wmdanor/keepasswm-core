#![forbid(unsafe_code)]

//! Pure, deterministic wire protocol definitions and strict codec for the `KeePassWM` SSH Sync
//! Protocol v1 (`kpwm-sync-v1`, specified in `rules/sync-protocol.md`).
//!
//! This crate performs no filesystem I/O, networking, clock reads, randomness, logging, or
//! global mutable state, and never reflects untrusted input or vault bytes in error displays.

mod codec;
mod error;
mod types;

pub use crate::codec::{
    encode_client_request_line, encode_server_message_line, parse_client_request_line,
    parse_server_message_line,
};
pub use crate::error::{ErrorCode, ProtocolError};
pub use crate::types::{
    BodyBytes, ClientRequest, KDBX_PRIMARY_SIGNATURE, KDBX_SECONDARY_SIGNATURE_V2,
    KDBX_SECONDARY_SIGNATURE_V3_V4, MAX_ERROR_MESSAGE_BYTES, MAX_FEATURE_NAME_BYTES, MAX_FEATURES,
    MAX_HEADER_BYTES, MAX_SERVER_VERSION_BYTES, MAX_VAULT_BYTES, MAX_VAULT_NAME_BYTES,
    MIN_KDBX_BYTES, PROTOCOL_NAME, PROTOCOL_VERSION, RequestId, ServerMessage, VaultHash,
    VaultName, VaultStat, validate_kdbx_header,
};
