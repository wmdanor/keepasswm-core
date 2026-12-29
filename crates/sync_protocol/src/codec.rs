use prost::Message;

use crate::error::{ErrorCode, ProtocolError};
use crate::types::{
    BodyBytes, ClientRequest, FRAME_PREFIX_LEN, MAX_HEADER_BYTES, PROTOCOL_VERSION, RequestId,
    ServerMessage, VaultHash, VaultName, VaultStat, validate_error_message, validate_features,
    validate_server_version,
};

#[derive(Clone, PartialEq, Message)]
struct WireVaultStat {
    #[prost(bool, tag = "1")]
    exists: bool,
    #[prost(bytes = "vec", tag = "2")]
    sha256: Vec<u8>,
    #[prost(uint64, tag = "3")]
    size: u64,
    #[prost(int64, tag = "4")]
    mtime: i64,
}

impl WireVaultStat {
    fn from_domain(stat: VaultStat) -> Self {
        match stat {
            VaultStat::Missing => Self {
                exists: false,
                sha256: Vec::new(),
                size: 0,
                mtime: 0,
            },
            VaultStat::Present {
                sha256,
                size,
                mtime,
            } => Self {
                exists: true,
                sha256: sha256.as_bytes().to_vec(),
                size,
                mtime,
            },
        }
    }

    fn try_into_domain(self) -> Result<VaultStat, ProtocolError> {
        if !self.exists {
            if self.sha256.is_empty() && self.size == 0 && self.mtime == 0 {
                Ok(VaultStat::Missing)
            } else {
                Err(ProtocolError::InvalidVaultStat)
            }
        } else if self.sha256.is_empty() {
            Err(ProtocolError::InvalidVaultStat)
        } else {
            let sha256 = VaultHash::from_slice(&self.sha256)?;
            Ok(VaultStat::Present {
                sha256,
                size: self.size,
                mtime: self.mtime,
            })
        }
    }
}

#[derive(Clone, PartialEq, Message)]
struct WireClientFrame {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(oneof = "WireClientRequest", tags = "2, 3, 4, 5, 6, 7, 8")]
    request: Option<WireClientRequest>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum WireClientRequest {
    #[prost(message, tag = "2")]
    Hello(WireHelloRequest),
    #[prost(message, tag = "3")]
    Ping(WirePingRequest),
    #[prost(message, tag = "4")]
    Stat(WireStatRequest),
    #[prost(message, tag = "5")]
    Get(WireGetRequest),
    #[prost(message, tag = "6")]
    Put(WirePutRequest),
    #[prost(message, tag = "7")]
    Subscribe(WireSubscribeRequest),
    #[prost(message, tag = "8")]
    Unsubscribe(WireUnsubscribeRequest),
}

#[derive(Clone, PartialEq, Message)]
struct WireHelloRequest {
    #[prost(uint32, tag = "1")]
    protocol_version: u32,
}

#[derive(Clone, PartialEq, Message)]
struct WirePingRequest {}

#[derive(Clone, PartialEq, Message)]
struct WireStatRequest {
    #[prost(string, tag = "1")]
    vault: String,
}

#[derive(Clone, PartialEq, Message)]
struct WireGetRequest {
    #[prost(string, tag = "1")]
    vault: String,
}

#[derive(Clone, PartialEq, Message)]
struct WirePutRequest {
    #[prost(string, tag = "1")]
    vault: String,
    #[prost(bytes = "vec", optional, tag = "2")]
    expected_sha256: Option<Vec<u8>>,
    #[prost(uint64, tag = "3")]
    body_bytes: u64,
}

#[derive(Clone, PartialEq, Message)]
struct WireSubscribeRequest {
    #[prost(string, tag = "1")]
    vault: String,
}

#[derive(Clone, PartialEq, Message)]
struct WireUnsubscribeRequest {
    #[prost(string, tag = "1")]
    vault: String,
}

#[derive(Clone, PartialEq, Message)]
struct WireServerFrame {
    #[prost(uint64, optional, tag = "1")]
    id: Option<u64>,
    #[prost(oneof = "WireServerPayload", tags = "2, 3, 4, 5, 6, 7, 8, 9")]
    payload: Option<WireServerPayload>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum WireServerPayload {
    #[prost(message, tag = "2")]
    HelloOk(WireHelloOkResponse),
    #[prost(message, tag = "3")]
    Pong(WirePongResponse),
    #[prost(message, tag = "4")]
    StatOk(WireStatOkResponse),
    #[prost(message, tag = "5")]
    UnsubscribeOk(WireUnsubscribeOkResponse),
    #[prost(message, tag = "6")]
    GetOk(WireGetOkResponse),
    #[prost(message, tag = "7")]
    Error(WireErrorResponse),
    #[prost(message, tag = "8")]
    Changed(WireChangedEvent),
    #[prost(message, tag = "9")]
    Heartbeat(WireHeartbeatEvent),
}

#[derive(Clone, PartialEq, Message)]
struct WireHelloOkResponse {
    #[prost(uint32, tag = "1")]
    protocol_version: u32,
    #[prost(string, tag = "2")]
    server_version: String,
    #[prost(uint64, tag = "3")]
    max_vault_bytes: u64,
    #[prost(string, repeated, tag = "4")]
    features: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct WirePongResponse {}

#[derive(Clone, PartialEq, Message)]
struct WireStatOkResponse {
    #[prost(message, optional, tag = "1")]
    stat: Option<WireVaultStat>,
}

#[derive(Clone, PartialEq, Message)]
struct WireUnsubscribeOkResponse {}

#[derive(Clone, PartialEq, Message)]
struct WireGetOkResponse {
    #[prost(bytes = "vec", tag = "1")]
    sha256: Vec<u8>,
    #[prost(uint64, tag = "2")]
    size: u64,
    #[prost(int64, tag = "3")]
    mtime: i64,
    #[prost(uint64, tag = "4")]
    body_bytes: u64,
}

#[derive(Clone, PartialEq, Message)]
struct WireErrorResponse {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, optional, tag = "3")]
    current: Option<WireVaultStat>,
}

#[derive(Clone, PartialEq, Message)]
struct WireChangedEvent {
    #[prost(string, tag = "1")]
    vault: String,
    #[prost(message, optional, tag = "2")]
    stat: Option<WireVaultStat>,
}

#[derive(Clone, PartialEq, Message)]
struct WireHeartbeatEvent {}

fn validate_header_len(len: usize) -> Result<u32, ProtocolError> {
    if len == 0 {
        return Err(ProtocolError::InvalidFraming);
    }
    if len > MAX_HEADER_BYTES {
        return Err(ProtocolError::HeaderTooLarge);
    }
    u32::try_from(len).map_err(|_| ProtocolError::HeaderTooLarge)
}

/// Encode a validated Protobuf header payload length (`1..=MAX_HEADER_BYTES`) into a 4-byte
/// big-endian unsigned integer prefix.
///
/// # Errors
/// Returns [`ProtocolError::InvalidFraming`] when `payload_len == 0`, or
/// [`ProtocolError::HeaderTooLarge`] when `payload_len > MAX_HEADER_BYTES`.
pub fn encode_frame_prefix(payload_len: usize) -> Result<[u8; FRAME_PREFIX_LEN], ProtocolError> {
    let len_u32 = validate_header_len(payload_len)?;
    Ok(len_u32.to_be_bytes())
}

/// Decode and validate a 4-byte big-endian unsigned integer frame header length prefix.
///
/// # Errors
/// Returns [`ProtocolError::InvalidFraming`] when the declared length is `0`, or
/// [`ProtocolError::HeaderTooLarge`] when the declared length exceeds [`MAX_HEADER_BYTES`].
pub fn decode_frame_prefix(prefix: [u8; FRAME_PREFIX_LEN]) -> Result<usize, ProtocolError> {
    let len_u32 = u32::from_be_bytes(prefix);
    let len = usize::try_from(len_u32).map_err(|_| ProtocolError::HeaderTooLarge)?;
    let _ = validate_header_len(len)?;
    Ok(len)
}

fn frame_payload(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let prefix = encode_frame_prefix(payload.len())?;
    let mut out = Vec::with_capacity(FRAME_PREFIX_LEN.saturating_add(payload.len()));
    out.extend_from_slice(&prefix);
    out.extend_from_slice(payload);
    Ok(out)
}

fn unframe_payload(frame: &[u8]) -> Result<&[u8], ProtocolError> {
    let Some((prefix, payload)) = frame.split_first_chunk::<FRAME_PREFIX_LEN>() else {
        return Err(ProtocolError::InvalidFraming);
    };
    let declared_len = decode_frame_prefix(*prefix)?;
    if payload.len() != declared_len {
        return Err(ProtocolError::InvalidFraming);
    }
    Ok(payload)
}

/// Encode a [`ClientRequest`] into raw Protobuf `keepasswm.sync.v1.ClientFrame` payload bytes
/// (without the 4-byte length prefix), verified to be within `1..=MAX_HEADER_BYTES`.
///
/// # Errors
/// Returns [`ProtocolError`] if the encoded payload length violates framing bounds.
pub fn encode_client_request_payload(request: &ClientRequest) -> Result<Vec<u8>, ProtocolError> {
    let (id, wire_req) = match request {
        ClientRequest::Hello { id, v } => (
            id.get(),
            WireClientRequest::Hello(WireHelloRequest {
                protocol_version: *v,
            }),
        ),
        ClientRequest::Ping { id } => (id.get(), WireClientRequest::Ping(WirePingRequest {})),
        ClientRequest::Stat { id, vault } => (
            id.get(),
            WireClientRequest::Stat(WireStatRequest {
                vault: vault.as_str().to_owned(),
            }),
        ),
        ClientRequest::Get { id, vault } => (
            id.get(),
            WireClientRequest::Get(WireGetRequest {
                vault: vault.as_str().to_owned(),
            }),
        ),
        ClientRequest::Put {
            id,
            vault,
            expected_sha256,
            body_bytes,
        } => (
            id.get(),
            WireClientRequest::Put(WirePutRequest {
                vault: vault.as_str().to_owned(),
                expected_sha256: expected_sha256.map(|hash| hash.as_bytes().to_vec()),
                body_bytes: body_bytes.get(),
            }),
        ),
        ClientRequest::Subscribe { id, vault } => (
            id.get(),
            WireClientRequest::Subscribe(WireSubscribeRequest {
                vault: vault.as_str().to_owned(),
            }),
        ),
        ClientRequest::Unsubscribe { id, vault } => (
            id.get(),
            WireClientRequest::Unsubscribe(WireUnsubscribeRequest {
                vault: vault.as_str().to_owned(),
            }),
        ),
    };

    let wire = WireClientFrame {
        id,
        request: Some(wire_req),
    };
    let payload = wire.encode_to_vec();
    let _ = validate_header_len(payload.len())?;
    Ok(payload)
}

/// Encode a [`ClientRequest`] as a length-prefixed binary frame header
/// (`[4-byte big-endian u32 length][Protobuf ClientFrame]`).
///
/// # Errors
/// Returns [`ProtocolError`] if the encoded payload violates framing bounds.
pub fn encode_client_request(request: &ClientRequest) -> Result<Vec<u8>, ProtocolError> {
    let payload = encode_client_request_payload(request)?;
    frame_payload(&payload)
}

/// Strictly decode raw Protobuf `keepasswm.sync.v1.ClientFrame` payload bytes (after reading the
/// 4-byte length prefix from the stream).
///
/// Enforces `1..=MAX_HEADER_BYTES`, valid Protobuf wire format and UTF-8, required `request`
/// `oneof`, and domain validation for `VaultName`, `VaultHash`, and `BodyBytes`.
///
/// # Errors
/// Returns a static [`ProtocolError`] variant describing why the payload was rejected.
pub fn decode_client_request_payload(payload: &[u8]) -> Result<ClientRequest, ProtocolError> {
    let _ = validate_header_len(payload.len())?;
    let raw = WireClientFrame::decode(payload).map_err(|_| ProtocolError::InvalidProtobuf)?;
    let id = RequestId::new(raw.id);
    let Some(request) = raw.request else {
        return Err(ProtocolError::UnknownOperation);
    };

    match request {
        WireClientRequest::Hello(hello) => Ok(ClientRequest::Hello {
            id,
            v: hello.protocol_version,
        }),
        WireClientRequest::Ping(_) => Ok(ClientRequest::Ping { id }),
        WireClientRequest::Stat(stat) => Ok(ClientRequest::Stat {
            id,
            vault: VaultName::parse(&stat.vault)?,
        }),
        WireClientRequest::Get(get) => Ok(ClientRequest::Get {
            id,
            vault: VaultName::parse(&get.vault)?,
        }),
        WireClientRequest::Put(put) => {
            let vault = VaultName::parse(&put.vault)?;
            let expected_sha256 = match put.expected_sha256 {
                Some(raw_hash) => Some(VaultHash::from_slice(&raw_hash)?),
                None => None,
            };
            let body_bytes = BodyBytes::new(put.body_bytes)?;
            Ok(ClientRequest::Put {
                id,
                vault,
                expected_sha256,
                body_bytes,
            })
        }
        WireClientRequest::Subscribe(sub) => Ok(ClientRequest::Subscribe {
            id,
            vault: VaultName::parse(&sub.vault)?,
        }),
        WireClientRequest::Unsubscribe(unsub) => Ok(ClientRequest::Unsubscribe {
            id,
            vault: VaultName::parse(&unsub.vault)?,
        }),
    }
}

/// Strictly decode a complete length-prefixed client request header frame
/// (`[4-byte big-endian u32 length][Protobuf ClientFrame]`).
///
/// # Errors
/// Returns a static [`ProtocolError`] variant if framing, Protobuf decoding, or validation fails.
pub fn decode_client_request(frame: &[u8]) -> Result<ClientRequest, ProtocolError> {
    let payload = unframe_payload(frame)?;
    decode_client_request_payload(payload)
}

fn encode_error_response(
    id: Option<RequestId>,
    error: ErrorCode,
    message: &str,
    current: Option<VaultStat>,
) -> Result<WireServerFrame, ProtocolError> {
    validate_error_message(message)?;
    let wire_current = match (error, current) {
        (ErrorCode::Conflict, Some(stat)) => Some(WireVaultStat::from_domain(stat)),
        (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            None,
        ) => None,
        (ErrorCode::Conflict, None)
        | (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            Some(_),
        ) => return Err(ProtocolError::InvalidErrorPayload),
    };
    Ok(WireServerFrame {
        id: id.map(RequestId::get),
        payload: Some(WireServerPayload::Error(WireErrorResponse {
            code: error.to_proto_i32(),
            message: message.to_owned(),
            current: wire_current,
        })),
    })
}

fn decode_error_response(
    raw_id: Option<u64>,
    err: WireErrorResponse,
) -> Result<ServerMessage, ProtocolError> {
    let id = raw_id.map(RequestId::new);
    let error = ErrorCode::from_proto_i32(err.code)?;
    validate_error_message(&err.message)?;
    let current = match (error, err.current) {
        (ErrorCode::Conflict, Some(raw_stat)) => Some(raw_stat.try_into_domain()?),
        (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            None,
        ) => None,
        (ErrorCode::Conflict, None)
        | (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            Some(_),
        ) => return Err(ProtocolError::InvalidErrorPayload),
    };
    Ok(ServerMessage::Error {
        id,
        error,
        message: err.message,
        current,
    })
}

/// Encode a [`ServerMessage`] into raw Protobuf `keepasswm.sync.v1.ServerFrame` payload bytes
/// (without the 4-byte length prefix), validating all domain invariants (`HelloOk`
/// `v`/`server_version`/`features`, `Error` `message` and `Conflict`/`current` pairing).
///
/// # Errors
/// Returns [`ProtocolError`] if any field violates `kpwm-sync-v1` invariants or framing bounds.
pub fn encode_server_message_payload(message: &ServerMessage) -> Result<Vec<u8>, ProtocolError> {
    let wire = match message {
        ServerMessage::HelloOk {
            id,
            v,
            server_version,
            max_vault_bytes,
            features,
        } => {
            if *v != PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion);
            }
            validate_server_version(server_version)?;
            validate_features(features)?;
            WireServerFrame {
                id: Some(id.get()),
                payload: Some(WireServerPayload::HelloOk(WireHelloOkResponse {
                    protocol_version: *v,
                    server_version: server_version.clone(),
                    max_vault_bytes: max_vault_bytes.get(),
                    features: features.clone(),
                })),
            }
        }
        ServerMessage::Pong { id } => WireServerFrame {
            id: Some(id.get()),
            payload: Some(WireServerPayload::Pong(WirePongResponse {})),
        },
        ServerMessage::StatOk { id, stat } => WireServerFrame {
            id: Some(id.get()),
            payload: Some(WireServerPayload::StatOk(WireStatOkResponse {
                stat: Some(WireVaultStat::from_domain(*stat)),
            })),
        },
        ServerMessage::UnsubscribeOk { id } => WireServerFrame {
            id: Some(id.get()),
            payload: Some(WireServerPayload::UnsubscribeOk(
                WireUnsubscribeOkResponse {},
            )),
        },
        ServerMessage::GetOk {
            id,
            sha256,
            mtime,
            body_bytes,
        } => WireServerFrame {
            id: Some(id.get()),
            payload: Some(WireServerPayload::GetOk(WireGetOkResponse {
                sha256: sha256.as_bytes().to_vec(),
                size: body_bytes.get(),
                mtime: *mtime,
                body_bytes: body_bytes.get(),
            })),
        },
        ServerMessage::Error {
            id,
            error,
            message,
            current,
        } => encode_error_response(*id, *error, message, *current)?,
        ServerMessage::Changed { vault, stat } => WireServerFrame {
            id: None,
            payload: Some(WireServerPayload::Changed(WireChangedEvent {
                vault: vault.as_str().to_owned(),
                stat: Some(WireVaultStat::from_domain(*stat)),
            })),
        },
        ServerMessage::Heartbeat => WireServerFrame {
            id: None,
            payload: Some(WireServerPayload::Heartbeat(WireHeartbeatEvent {})),
        },
    };

    let payload = wire.encode_to_vec();
    let _ = validate_header_len(payload.len())?;
    Ok(payload)
}

/// Encode a [`ServerMessage`] as a length-prefixed binary frame header
/// (`[4-byte big-endian u32 length][Protobuf ServerFrame]`).
///
/// # Errors
/// Returns [`ProtocolError`] if any field violates `kpwm-sync-v1` invariants or framing bounds.
pub fn encode_server_message(message: &ServerMessage) -> Result<Vec<u8>, ProtocolError> {
    let payload = encode_server_message_payload(message)?;
    frame_payload(&payload)
}

fn require_response_id(id: Option<u64>) -> Result<RequestId, ProtocolError> {
    id.map(RequestId::new)
        .ok_or(ProtocolError::InvalidResponseId)
}

fn require_no_event_id(id: Option<u64>) -> Result<(), ProtocolError> {
    if id.is_some() {
        return Err(ProtocolError::InvalidResponseId);
    }
    Ok(())
}

/// Strictly decode raw Protobuf `keepasswm.sync.v1.ServerFrame` payload bytes (after reading the
/// 4-byte length prefix from the stream).
///
/// Enforces `1..=MAX_HEADER_BYTES`, valid Protobuf wire format and UTF-8, required `payload`
/// `oneof`, `id` presence rules (required on non-error responses, optional on errors, forbidden
/// on push events), and all domain invariants for `HelloOk`, `VaultStat`, `GetOk`, `Error`,
/// and `Changed`.
///
/// # Errors
/// Returns a static [`ProtocolError`] variant describing why the payload was rejected.
pub fn decode_server_message_payload(payload: &[u8]) -> Result<ServerMessage, ProtocolError> {
    let _ = validate_header_len(payload.len())?;
    let raw = WireServerFrame::decode(payload).map_err(|_| ProtocolError::InvalidProtobuf)?;
    let Some(body) = raw.payload else {
        return Err(ProtocolError::UnknownMessageKind);
    };

    match body {
        WireServerPayload::HelloOk(hello) => {
            let id = require_response_id(raw.id)?;
            if hello.protocol_version != PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion);
            }
            validate_server_version(&hello.server_version)?;
            let max_vault_bytes = BodyBytes::new(hello.max_vault_bytes)?;
            validate_features(&hello.features)?;
            Ok(ServerMessage::HelloOk {
                id,
                v: hello.protocol_version,
                server_version: hello.server_version,
                max_vault_bytes,
                features: hello.features,
            })
        }
        WireServerPayload::Pong(_) => {
            let id = require_response_id(raw.id)?;
            Ok(ServerMessage::Pong { id })
        }
        WireServerPayload::StatOk(stat_ok) => {
            let id = require_response_id(raw.id)?;
            let stat = stat_ok
                .stat
                .ok_or(ProtocolError::InvalidVaultStat)?
                .try_into_domain()?;
            Ok(ServerMessage::StatOk { id, stat })
        }
        WireServerPayload::UnsubscribeOk(_) => {
            let id = require_response_id(raw.id)?;
            Ok(ServerMessage::UnsubscribeOk { id })
        }
        WireServerPayload::GetOk(get_ok) => {
            let id = require_response_id(raw.id)?;
            let sha256 = VaultHash::from_slice(&get_ok.sha256)?;
            let body_bytes = BodyBytes::new(get_ok.body_bytes)?;
            if get_ok.size != body_bytes.get() {
                return Err(ProtocolError::InconsistentBodySize);
            }
            Ok(ServerMessage::GetOk {
                id,
                sha256,
                mtime: get_ok.mtime,
                body_bytes,
            })
        }
        WireServerPayload::Error(err) => decode_error_response(raw.id, err),
        WireServerPayload::Changed(changed) => {
            require_no_event_id(raw.id)?;
            let vault = VaultName::parse(&changed.vault)?;
            let stat = changed
                .stat
                .ok_or(ProtocolError::InvalidVaultStat)?
                .try_into_domain()?;
            Ok(ServerMessage::Changed { vault, stat })
        }
        WireServerPayload::Heartbeat(_) => {
            require_no_event_id(raw.id)?;
            Ok(ServerMessage::Heartbeat)
        }
    }
}

/// Strictly decode a complete length-prefixed server message header frame
/// (`[4-byte big-endian u32 length][Protobuf ServerFrame]`).
///
/// # Errors
/// Returns a static [`ProtocolError`] variant if framing, Protobuf decoding, or validation fails.
pub fn decode_server_message(frame: &[u8]) -> Result<ServerMessage, ProtocolError> {
    let payload = unframe_payload(frame)?;
    decode_server_message_payload(payload)
}
