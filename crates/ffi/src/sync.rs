//! Stateless JSON-over-C-ABI bindings for `kpwm-sync-v1` (`keepasswm-core-sync-protocol`).
//!
//! All 64-bit integer fields (`id`, `size`, `body_bytes`, `max_vault_bytes`, `mtime`) are encoded
//! as canonical base-10 ASCII strings so every host runtime (Qt `QJsonValue`, C#, JS) preserves
//! full 64-bit precision without IEEE-754 double rounding above `2^53 - 1`.
//! Binary wire buffers use strict RFC 4648 standard Base64 (`base64::engine::general_purpose::STANDARD`)
//! and SHA-256 digests use canonical 64-character lowercase ASCII hexadecimal.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use keepasswm_core_sync_protocol::{
    BodyBytes, ClientRequest, ProtocolError, RequestId, ServerMessage, VaultHash, VaultName,
    VaultStat, decode_server_message, decode_server_message_payload, encode_client_request,
    validate_kdbx_header,
};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

use crate::protocol::{Status, deserialize_json_object, serialize_response};

/// Rules version for all v1 `sync.*` FFI operations.
pub const SYNC_PROTOCOL_RULES_VERSION: u32 = 1;

/// Operation identifier for encoding a `kpwm-sync-v1` client request into a framed Protobuf header.
pub const SYNC_ENCODE_CLIENT_REQUEST_OP: &str = "sync.encode_client_request";

/// Operation identifier for decoding an unframed `kpwm-sync-v1` server Protobuf payload.
pub const SYNC_DECODE_SERVER_PAYLOAD_OP: &str = "sync.decode_server_payload";

/// Operation identifier for decoding a length-prefixed `kpwm-sync-v1` server Protobuf frame.
pub const SYNC_DECODE_SERVER_FRAME_OP: &str = "sync.decode_server_frame";

/// Operation identifier for validating a `kpwm-sync-v1` flat `.kdbx` vault filename.
pub const SYNC_VALIDATE_VAULT_NAME_OP: &str = "sync.validate_vault_name";

/// Operation identifier for validating leading KDBX binary magic header bytes.
pub const SYNC_VALIDATE_KDBX_HEADER_OP: &str = "sync.validate_kdbx_header";

/// Unsigned 64-bit integer serialized/deserialized strictly as a canonical base-10 ASCII string
/// (`"0"` or `[1-9][0-9]*` within `0..=u64::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecimalU64(u64);

impl<'de> Deserialize<'de> for DecimalU64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecimalU64Visitor;

        impl Visitor<'_> for DecimalU64Visitor {
            type Value = DecimalU64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical base-10 unsigned 64-bit decimal string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let is_canonical = value == "0"
                    || (!value.is_empty()
                        && !value.starts_with('0')
                        && value.bytes().all(|b| b.is_ascii_digit()));
                if !is_canonical {
                    return Err(E::custom("invalid canonical base-10 u64 string"));
                }
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| E::custom("u64 decimal overflow"))?;
                Ok(DecimalU64(parsed))
            }
        }

        deserializer.deserialize_str(DecimalU64Visitor)
    }
}

/// Distinguishes omitted keys (`Absent`), explicit JSON `null` (`Null`), and non-null values
/// (`Present`) so non-nullable fields reject explicit `null` even when omitted on other variants.
#[derive(Debug, Default)]
enum FieldPresence<T> {
    #[default]
    Absent,
    Null,
    Present(T),
}

impl<'de, T> Deserialize<'de> for FieldPresence<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<T>::deserialize(deserializer)? {
            Some(value) => Ok(Self::Present(value)),
            None => Ok(Self::Null),
        }
    }
}

impl<T> FieldPresence<T> {
    fn require_absent(self) -> Result<(), Status> {
        match self {
            Self::Absent => Ok(()),
            Self::Null | Self::Present(_) => Err(Status::BadInput),
        }
    }

    fn require_present(self) -> Result<T, Status> {
        match self {
            Self::Present(value) => Ok(value),
            Self::Absent | Self::Null => Err(Status::BadInput),
        }
    }

    fn into_optional(self) -> Option<T> {
        match self {
            Self::Present(value) => Some(value),
            Self::Absent | Self::Null => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodeClientRequestInput {
    op: String,
    id: DecimalU64,
    #[serde(default)]
    protocol_version: FieldPresence<u32>,
    #[serde(default)]
    vault: FieldPresence<String>,
    #[serde(default)]
    expected_sha256: FieldPresence<String>,
    #[serde(default)]
    body_bytes: FieldPresence<DecimalU64>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum EncodeClientRequestOutput {
    Ok { ok: bool, frame_b64: String },
    Err { ok: bool, error: &'static str },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodeServerPayloadInput {
    payload_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodeServerFrameInput {
    frame_b64: String,
}

#[derive(Debug, Serialize)]
struct VaultStatDto {
    exists: bool,
    sha256: Option<String>,
    size: String,
    mtime: String,
}

impl VaultStatDto {
    fn from_domain(stat: VaultStat) -> Self {
        Self {
            exists: stat.exists(),
            sha256: stat.sha256().map(VaultHash::to_hex_string),
            size: stat.size().to_string(),
            mtime: stat.mtime().to_string(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ServerMessageDto {
    HelloOk {
        id: String,
        protocol_version: u32,
        server_version: String,
        max_vault_bytes: String,
        features: Vec<String>,
    },
    Pong {
        id: String,
    },
    StatOk {
        id: String,
        stat: VaultStatDto,
    },
    UnsubscribeOk {
        id: String,
    },
    GetOk {
        id: String,
        sha256: String,
        size: String,
        mtime: String,
        body_bytes: String,
    },
    Error {
        id: Option<String>,
        code: &'static str,
        message: String,
        current: Option<VaultStatDto>,
    },
    Changed {
        vault: String,
        stat: VaultStatDto,
    },
    Heartbeat,
}

impl ServerMessageDto {
    fn from_domain(message: ServerMessage) -> Self {
        match message {
            ServerMessage::HelloOk {
                id,
                v,
                server_version,
                max_vault_bytes,
                features,
            } => Self::HelloOk {
                id: id.to_string(),
                protocol_version: v,
                server_version,
                max_vault_bytes: max_vault_bytes.get().to_string(),
                features,
            },
            ServerMessage::Pong { id } => Self::Pong { id: id.to_string() },
            ServerMessage::StatOk { id, stat } => Self::StatOk {
                id: id.to_string(),
                stat: VaultStatDto::from_domain(stat),
            },
            ServerMessage::UnsubscribeOk { id } => Self::UnsubscribeOk { id: id.to_string() },
            ServerMessage::GetOk {
                id,
                sha256,
                mtime,
                body_bytes,
            } => {
                let len = body_bytes.get().to_string();
                Self::GetOk {
                    id: id.to_string(),
                    sha256: sha256.to_hex_string(),
                    size: len.clone(),
                    mtime: mtime.to_string(),
                    body_bytes: len,
                }
            }
            ServerMessage::Error {
                id,
                error,
                message,
                current,
            } => Self::Error {
                id: id.map(|req_id| req_id.to_string()),
                code: error.as_str(),
                message,
                current: current.map(VaultStatDto::from_domain),
            },
            ServerMessage::Changed { vault, stat } => Self::Changed {
                vault: vault.as_str().to_owned(),
                stat: VaultStatDto::from_domain(stat),
            },
            ServerMessage::Heartbeat => Self::Heartbeat,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum DecodeServerOutput {
    Ok { ok: bool, message: ServerMessageDto },
    Err { ok: bool, error: &'static str },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateVaultNameInput {
    vault: String,
}

#[derive(Debug, Serialize)]
struct ValidateVaultNameOutput {
    valid: bool,
    error: Option<&'static str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateKdbxHeaderInput {
    header_b64: String,
}

#[derive(Debug, Serialize)]
struct ValidateKdbxHeaderOutput {
    valid: bool,
}

fn decode_base64_strict(encoded: &str) -> Result<Vec<u8>, Status> {
    BASE64_STANDARD
        .decode(encoded)
        .map_err(|_| Status::BadInput)
}

fn build_client_request(
    input: EncodeClientRequestInput,
) -> Result<Result<ClientRequest, ProtocolError>, Status> {
    let id = RequestId::new(input.id.0);
    match input.op.as_str() {
        "hello" => {
            let v = input.protocol_version.require_present()?;
            input.vault.require_absent()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(Ok(ClientRequest::Hello { id, v }))
        }
        "ping" => {
            input.protocol_version.require_absent()?;
            input.vault.require_absent()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(Ok(ClientRequest::Ping { id }))
        }
        "stat" => {
            input.protocol_version.require_absent()?;
            let raw_vault = input.vault.require_present()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(VaultName::parse(&raw_vault).map(|vault| ClientRequest::Stat { id, vault }))
        }
        "get" => {
            input.protocol_version.require_absent()?;
            let raw_vault = input.vault.require_present()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(VaultName::parse(&raw_vault).map(|vault| ClientRequest::Get { id, vault }))
        }
        "put" => {
            input.protocol_version.require_absent()?;
            let raw_vault = input.vault.require_present()?;
            let raw_hash = input.expected_sha256.into_optional();
            let raw_body_bytes = input.body_bytes.require_present()?;

            let vault = match VaultName::parse(&raw_vault) {
                Ok(v) => v,
                Err(err) => return Ok(Err(err)),
            };
            let expected_sha256 = match raw_hash {
                Some(hex) => match VaultHash::parse_hex(&hex) {
                    Ok(hash) => Some(hash),
                    Err(err) => return Ok(Err(err)),
                },
                None => None,
            };
            let body_bytes = match BodyBytes::new(raw_body_bytes.0) {
                Ok(size) => size,
                Err(err) => return Ok(Err(err)),
            };
            Ok(Ok(ClientRequest::Put {
                id,
                vault,
                expected_sha256,
                body_bytes,
            }))
        }
        "subscribe" => {
            input.protocol_version.require_absent()?;
            let raw_vault = input.vault.require_present()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(VaultName::parse(&raw_vault).map(|vault| ClientRequest::Subscribe { id, vault }))
        }
        "unsubscribe" => {
            input.protocol_version.require_absent()?;
            let raw_vault = input.vault.require_present()?;
            input.expected_sha256.require_absent()?;
            input.body_bytes.require_absent()?;
            Ok(VaultName::parse(&raw_vault).map(|vault| ClientRequest::Unsubscribe { id, vault }))
        }
        _ => Err(Status::BadInput),
    }
}

/// Handle `sync.encode_client_request` (`rules: 1`).
pub fn handle_encode_client_request(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: EncodeClientRequestInput = deserialize_json_object(raw_input)?;
    let encoded = match build_client_request(input)? {
        Ok(request) => encode_client_request(&request),
        Err(err) => Err(err),
    };
    let output = match encoded {
        Ok(frame) => EncodeClientRequestOutput::Ok {
            ok: true,
            frame_b64: BASE64_STANDARD.encode(&frame),
        },
        Err(err) => EncodeClientRequestOutput::Err {
            ok: false,
            error: err.as_str(),
        },
    };
    serialize_response(
        SYNC_ENCODE_CLIENT_REQUEST_OP,
        SYNC_PROTOCOL_RULES_VERSION,
        output,
    )
}

fn format_decode_server_output(result: Result<ServerMessage, ProtocolError>) -> DecodeServerOutput {
    match result {
        Ok(message) => DecodeServerOutput::Ok {
            ok: true,
            message: ServerMessageDto::from_domain(message),
        },
        Err(err) => DecodeServerOutput::Err {
            ok: false,
            error: err.as_str(),
        },
    }
}

/// Handle `sync.decode_server_payload` (`rules: 1`).
pub fn handle_decode_server_payload(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: DecodeServerPayloadInput = deserialize_json_object(raw_input)?;
    let payload = decode_base64_strict(&input.payload_b64)?;
    let output = format_decode_server_output(decode_server_message_payload(&payload));
    serialize_response(
        SYNC_DECODE_SERVER_PAYLOAD_OP,
        SYNC_PROTOCOL_RULES_VERSION,
        output,
    )
}

/// Handle `sync.decode_server_frame` (`rules: 1`).
pub fn handle_decode_server_frame(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: DecodeServerFrameInput = deserialize_json_object(raw_input)?;
    let frame = decode_base64_strict(&input.frame_b64)?;
    let output = format_decode_server_output(decode_server_message(&frame));
    serialize_response(
        SYNC_DECODE_SERVER_FRAME_OP,
        SYNC_PROTOCOL_RULES_VERSION,
        output,
    )
}

/// Handle `sync.validate_vault_name` (`rules: 1`).
pub fn handle_validate_vault_name(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: ValidateVaultNameInput = deserialize_json_object(raw_input)?;
    let output = match VaultName::parse(&input.vault) {
        Ok(_) => ValidateVaultNameOutput {
            valid: true,
            error: None,
        },
        Err(err) => ValidateVaultNameOutput {
            valid: false,
            error: Some(err.as_str()),
        },
    };
    serialize_response(
        SYNC_VALIDATE_VAULT_NAME_OP,
        SYNC_PROTOCOL_RULES_VERSION,
        output,
    )
}

/// Handle `sync.validate_kdbx_header` (`rules: 1`).
pub fn handle_validate_kdbx_header(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: ValidateKdbxHeaderInput = deserialize_json_object(raw_input)?;
    let header_bytes = decode_base64_strict(&input.header_b64)?;
    let output = ValidateKdbxHeaderOutput {
        valid: validate_kdbx_header(&header_bytes).is_ok(),
    };
    serialize_response(
        SYNC_VALIDATE_KDBX_HEADER_OP,
        SYNC_PROTOCOL_RULES_VERSION,
        output,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_u64_rejects_non_canonical_and_non_string_values() {
        for valid in ["\"0\"", "\"1\"", "\"18446744073709551615\""] {
            assert!(
                serde_json::from_str::<DecimalU64>(valid).is_ok(),
                "expected valid DecimalU64 for {valid}"
            );
        }
        for invalid in [
            "0",
            "123",
            "null",
            "true",
            "\"\"",
            "\"00\"",
            "\"01\"",
            "\"+1\"",
            "\"-1\"",
            "\" 1\"",
            "\"1 \"",
            "\"1a\"",
            "\"18446744073709551616\"",
        ] {
            let err = serde_json::from_str::<DecimalU64>(invalid).unwrap_err();
            assert!(!err.to_string().is_empty(), "expected error for {invalid}");
        }
        let type_err = serde_json::from_str::<DecimalU64>("42").unwrap_err();
        assert!(
            type_err
                .to_string()
                .contains("canonical base-10 unsigned 64-bit decimal string"),
            "unexpected type error: {type_err}"
        );
    }
}
