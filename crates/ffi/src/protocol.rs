use serde::{Deserialize, Serialize};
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

static SUPPORTED_OPERATIONS: &[OperationInfo] = &[OperationInfo {
    op: CORE_PING_OP,
    rules: &[CORE_PING_RULES_VERSION],
}];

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
    let envelope: RequestEnvelope<'_> =
        serde_json::from_str(input_str).map_err(|_| Status::BadInput)?;

    #[cfg(test)]
    maybe_trigger_test_panic(&envelope.op);

    match (envelope.op.as_str(), envelope.rules) {
        (CORE_PING_OP, CORE_PING_RULES_VERSION) => handle_core_ping(envelope.input.get()),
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
    let input: PingInput = serde_json::from_str(raw_input).map_err(|_| Status::BadInput)?;
    if input.message.len() > MAX_PING_MESSAGE_BYTES {
        return Err(Status::BadInput);
    }

    let response = ResponseEnvelope {
        op: CORE_PING_OP,
        rules: CORE_PING_RULES_VERSION,
        output: PingOutput {
            message: input.message,
        },
    };
    serde_json::to_vec(&response).map_err(|_| Status::InternalError)
}
