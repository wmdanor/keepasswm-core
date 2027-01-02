use std::fmt;
use std::marker::PhantomData;

use keepasswm_core_merge::{MergeInput, MetadataMergeInput};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;

/// Maximum accepted UTF-8 JSON request length in bytes (16 MiB).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted byte length of `core.ping`'s `message` field.
pub const MAX_PING_MESSAGE_BYTES: usize = 1024;

/// Wire / C ABI version reported by `kpwm_core_version`.
pub const ABI_VERSION: u32 = 1;

/// Operation identifier for the Step 1 smoke-test ping operation.
pub const CORE_PING_OP: &str = "core.ping";

/// Rules version for `core.ping`.
pub const CORE_PING_RULES_VERSION: u32 = 1;

/// Operation identifier for the v1 database sync merge planner.
pub const MERGE_PLAN_OP: &str = "merge.plan";

/// Rules version for `merge.plan`.
pub const MERGE_PLAN_RULES_VERSION: u32 = 1;

/// Operation identifier for the v1 vault metadata merge planner.
pub const MERGE_PLAN_METADATA_OP: &str = "merge.plan_metadata";

/// Rules version for `merge.plan_metadata`.
pub const MERGE_PLAN_METADATA_RULES_VERSION: u32 = 1;

/// Status codes returned across the C FFI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    BadInput,
    UnknownOp,
    InternalError,
}

impl Status {
    /// Convert to the fixed-width `kpwm_status_t` (`int32_t`) C ABI representation.
    #[must_use]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Ok => 0,
            Self::BadInput => 1,
            Self::UnknownOp => 2,
            Self::InternalError => 3,
        }
    }
}

/// Wrapper enforcing that `T` deserializes strictly from a JSON object (`{...}`),
/// rejecting serde's default positional array (`[...]`) struct representation.
#[derive(Debug)]
pub(crate) struct JsonObject<T>(pub(crate) T);

impl<'de, T> Deserialize<'de> for JsonObject<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ObjectOnlyVisitor<T>(PhantomData<T>);

        impl<'de, T> Visitor<'de> for ObjectOnlyVisitor<T>
        where
            T: Deserialize<'de>,
        {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let value = T::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(JsonObject(value))
            }
        }

        deserializer.deserialize_map(ObjectOnlyVisitor(PhantomData))
    }
}

pub(crate) fn deserialize_json_object<'de, T>(raw: &'de str) -> Result<T, Status>
where
    T: Deserialize<'de>,
{
    serde_json::from_str::<JsonObject<T>>(raw)
        .map(|wrapper| wrapper.0)
        .map_err(|_| Status::BadInput)
}

pub(crate) fn serialize_response<T: Serialize>(
    op: &'static str,
    rules: u32,
    output: T,
) -> Result<Vec<u8>, Status> {
    let response = ResponseEnvelope { op, rules, output };
    serde_json::to_vec(&response).map_err(|_| Status::InternalError)
}

#[derive(Debug, Serialize)]
struct OperationInfo {
    op: &'static str,
    rules: &'static [u32],
}

#[derive(Debug, Serialize)]
struct VersionResponse {
    version: &'static str,
    abi: u32,
    operations: &'static [OperationInfo],
}

static SUPPORTED_OPERATIONS: &[OperationInfo] = &[
    OperationInfo {
        op: CORE_PING_OP,
        rules: &[CORE_PING_RULES_VERSION],
    },
    OperationInfo {
        op: MERGE_PLAN_OP,
        rules: &[MERGE_PLAN_RULES_VERSION],
    },
    OperationInfo {
        op: MERGE_PLAN_METADATA_OP,
        rules: &[MERGE_PLAN_METADATA_RULES_VERSION],
    },
    OperationInfo {
        op: crate::sync::SYNC_ENCODE_CLIENT_REQUEST_OP,
        rules: &[crate::sync::SYNC_PROTOCOL_RULES_VERSION],
    },
    OperationInfo {
        op: crate::sync::SYNC_DECODE_SERVER_PAYLOAD_OP,
        rules: &[crate::sync::SYNC_PROTOCOL_RULES_VERSION],
    },
    OperationInfo {
        op: crate::sync::SYNC_DECODE_SERVER_FRAME_OP,
        rules: &[crate::sync::SYNC_PROTOCOL_RULES_VERSION],
    },
    OperationInfo {
        op: crate::sync::SYNC_VALIDATE_VAULT_NAME_OP,
        rules: &[crate::sync::SYNC_PROTOCOL_RULES_VERSION],
    },
    OperationInfo {
        op: crate::sync::SYNC_VALIDATE_KDBX_HEADER_OP,
        rules: &[crate::sync::SYNC_PROTOCOL_RULES_VERSION],
    },
    OperationInfo {
        op: crate::release_verify::RELEASE_VERIFY_METADATA_OP,
        rules: &[crate::release_verify::RELEASE_VERIFY_RULES_VERSION],
    },
    OperationInfo {
        op: crate::release_verify::RELEASE_VERIFY_ROOT_CHAIN_OP,
        rules: &[crate::release_verify::RELEASE_VERIFY_RULES_VERSION],
    },
    OperationInfo {
        op: crate::release_verify::RELEASE_VERIFY_ARTIFACT_OP,
        rules: &[crate::release_verify::RELEASE_VERIFY_RULES_VERSION],
    },
    OperationInfo {
        op: crate::release_verify::RELEASE_VERIFY_PINNED_ANCHOR_OP,
        rules: &[crate::release_verify::RELEASE_VERIFY_RULES_VERSION],
    },
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestEnvelope<'a> {
    op: String,
    rules: u32,
    #[serde(borrow)]
    input: &'a RawValue,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PingInput {
    message: String,
}

#[derive(Debug, Serialize)]
struct PingOutput {
    message: String,
}

#[derive(Debug, Serialize)]
struct ResponseEnvelope<T: Serialize> {
    op: &'static str,
    rules: u32,
    output: T,
}

/// Returns `true` when `len` is within the accepted non-empty request byte range.
#[must_use]
pub const fn is_valid_input_len(len: usize) -> bool {
    len > 0 && len <= MAX_INPUT_BYTES
}

/// Serialize the library version and supported operations metadata as UTF-8 JSON bytes.
pub fn version_json() -> Result<Vec<u8>, Status> {
    let payload = VersionResponse {
        version: env!("CARGO_PKG_VERSION"),
        abi: ABI_VERSION,
        operations: SUPPORTED_OPERATIONS,
    };
    serde_json::to_vec(&payload).map_err(|_| Status::InternalError)
}

/// Validate and dispatch a UTF-8 JSON request payload.
pub fn dispatch_json(input_bytes: &[u8]) -> Result<Vec<u8>, Status> {
    let input_str = std::str::from_utf8(input_bytes).map_err(|_| Status::BadInput)?;
    let envelope: RequestEnvelope<'_> = deserialize_json_object(input_str)?;

    #[cfg(test)]
    maybe_trigger_test_panic(&envelope.op);

    match (envelope.op.as_str(), envelope.rules) {
        (CORE_PING_OP, CORE_PING_RULES_VERSION) => handle_core_ping(envelope.input.get()),
        (MERGE_PLAN_OP, MERGE_PLAN_RULES_VERSION) => handle_merge_plan(envelope.input.get()),
        (MERGE_PLAN_METADATA_OP, MERGE_PLAN_METADATA_RULES_VERSION) => {
            handle_merge_plan_metadata(envelope.input.get())
        }
        (crate::sync::SYNC_ENCODE_CLIENT_REQUEST_OP, crate::sync::SYNC_PROTOCOL_RULES_VERSION) => {
            crate::sync::handle_encode_client_request(envelope.input.get())
        }
        (crate::sync::SYNC_DECODE_SERVER_PAYLOAD_OP, crate::sync::SYNC_PROTOCOL_RULES_VERSION) => {
            crate::sync::handle_decode_server_payload(envelope.input.get())
        }
        (crate::sync::SYNC_DECODE_SERVER_FRAME_OP, crate::sync::SYNC_PROTOCOL_RULES_VERSION) => {
            crate::sync::handle_decode_server_frame(envelope.input.get())
        }
        (crate::sync::SYNC_VALIDATE_VAULT_NAME_OP, crate::sync::SYNC_PROTOCOL_RULES_VERSION) => {
            crate::sync::handle_validate_vault_name(envelope.input.get())
        }
        (crate::sync::SYNC_VALIDATE_KDBX_HEADER_OP, crate::sync::SYNC_PROTOCOL_RULES_VERSION) => {
            crate::sync::handle_validate_kdbx_header(envelope.input.get())
        }
        (
            crate::release_verify::RELEASE_VERIFY_METADATA_OP,
            crate::release_verify::RELEASE_VERIFY_RULES_VERSION,
        ) => crate::release_verify::handle_verify_metadata(envelope.input.get()),
        (
            crate::release_verify::RELEASE_VERIFY_ROOT_CHAIN_OP,
            crate::release_verify::RELEASE_VERIFY_RULES_VERSION,
        ) => crate::release_verify::handle_verify_root_chain(envelope.input.get()),
        (
            crate::release_verify::RELEASE_VERIFY_ARTIFACT_OP,
            crate::release_verify::RELEASE_VERIFY_RULES_VERSION,
        ) => crate::release_verify::handle_verify_artifact(envelope.input.get()),
        (
            crate::release_verify::RELEASE_VERIFY_PINNED_ANCHOR_OP,
            crate::release_verify::RELEASE_VERIFY_RULES_VERSION,
        ) => crate::release_verify::handle_pinned_anchor(envelope.input.get()),
        _ => Err(Status::UnknownOp),
    }
}

#[cfg(test)]
fn maybe_trigger_test_panic(op: &str) {
    assert_ne!(
        op, "__test.panic",
        "forced test panic inside kpwm_core_call"
    );
}

fn handle_core_ping(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: PingInput = deserialize_json_object(raw_input)?;
    if input.message.len() > MAX_PING_MESSAGE_BYTES {
        return Err(Status::BadInput);
    }

    serialize_response(
        CORE_PING_OP,
        CORE_PING_RULES_VERSION,
        PingOutput {
            message: input.message,
        },
    )
}

fn handle_merge_plan(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: MergeInput = serde_json::from_str(raw_input).map_err(|_| Status::BadInput)?;
    let output = keepasswm_core_merge::plan_merge(&input).map_err(|_| Status::BadInput)?;

    serialize_response(MERGE_PLAN_OP, MERGE_PLAN_RULES_VERSION, output)
}

fn handle_merge_plan_metadata(raw_input: &str) -> Result<Vec<u8>, Status> {
    let input: MetadataMergeInput = deserialize_json_object(raw_input)?;
    let output = keepasswm_core_merge::plan_metadata_merge(&input).map_err(|_| Status::BadInput)?;

    serialize_response(
        MERGE_PLAN_METADATA_OP,
        MERGE_PLAN_METADATA_RULES_VERSION,
        output,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_object_wrapper_reports_expected_type_for_non_objects() {
        for bad in ["[]", r#"["hi"]"#, "null", "true", "42", r#""hi""#] {
            let err = serde_json::from_str::<JsonObject<PingInput>>(bad).unwrap_err();
            assert!(
                err.to_string().contains("a JSON object"),
                "unexpected error for {bad}: {err}"
            );
        }
    }
}
