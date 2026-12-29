use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ProtocolError};
use crate::types::{
    BodyBytes, ClientRequest, MAX_HEADER_BYTES, PROTOCOL_VERSION, RequestId, ServerMessage,
    VaultHash, VaultName, VaultStat, validate_error_message, validate_features,
    validate_server_version,
};

/// Wrapper enforcing that `T` deserializes strictly from a JSON object (`{...}`),
/// rejecting serde's default positional array (`[...]`) struct representation.
#[derive(Debug)]
pub(crate) struct JsonObject<T>(T);

impl<T> JsonObject<T> {
    pub(crate) fn into_inner(self) -> T {
        self.0
    }
}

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

/// Three-state representation distinguishing an omitted JSON key from explicit `null` or a value.
#[derive(Default)]
pub(crate) enum NullableField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T> NullableField<T> {
    pub(crate) fn into_present<E: de::Error>(
        self,
        field_name: &'static str,
    ) -> Result<Option<T>, E> {
        match self {
            Self::Missing => Err(E::missing_field(field_name)),
            Self::Null => Ok(None),
            Self::Value(value) => Ok(Some(value)),
        }
    }

    fn into_present_option(self) -> Result<Option<T>, ProtocolError> {
        match self {
            Self::Missing => Err(ProtocolError::InvalidJson),
            Self::Null => Ok(None),
            Self::Value(value) => Ok(Some(value)),
        }
    }
}

/// Deserialize an explicitly present nullable field (`null` -> `Null`, value -> `Value(v)`).
/// Paired with `#[serde(default)]`, an omitted JSON key stays `Missing` and is rejected.
pub(crate) fn deserialize_present_nullable<'de, D, T>(
    deserializer: D,
) -> Result<NullableField<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(match Option::<T>::deserialize(deserializer)? {
        Some(value) => NullableField::Value(value),
        None => NullableField::Null,
    })
}

/// Returns `true` if `byte` is a forbidden raw ASCII control byte (`0x00..=0x1F` or `0x7F`).
const fn is_forbidden_header_byte(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7F
}

/// Validate framing (`<= MAX_HEADER_BYTES`, single trailing `\n`, no control bytes) and UTF-8.
fn validate_header_line_utf8(line: &[u8]) -> Result<&str, ProtocolError> {
    if line.len() > MAX_HEADER_BYTES {
        return Err(ProtocolError::HeaderTooLarge);
    }
    let Some(payload) = line.strip_suffix(b"\n") else {
        return Err(ProtocolError::InvalidFraming);
    };
    if payload.is_empty() || payload.iter().any(|&b| is_forbidden_header_byte(b)) {
        return Err(ProtocolError::InvalidFraming);
    }
    std::str::from_utf8(payload).map_err(|_| ProtocolError::InvalidUtf8)
}

/// Non-`Default` witness returned by strict JSON object validation.
#[derive(Debug)]
struct Validated;

/// Validate that `text` is a single strict JSON object with no duplicate keys at any depth,
/// no floating-point numbers, and no trailing tokens.
fn verify_strict_json_object(text: &str) -> Result<(), ProtocolError> {
    let mut duplicate_found = false;
    let mut de = serde_json::Deserializer::from_str(text);
    let result = TopLevelObjectSeed(&mut duplicate_found).deserialize(&mut de);
    if duplicate_found {
        return Err(ProtocolError::DuplicateKey);
    }
    let _: Validated = result.map_err(|_| ProtocolError::InvalidJson)?;
    de.end().map_err(|_| ProtocolError::InvalidJson)
}

struct TopLevelObjectSeed<'a>(&'a mut bool);

impl<'de> DeserializeSeed<'de> for TopLevelObjectSeed<'_> {
    type Value = Validated;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TopLevelVisitor<'a>(&'a mut bool);

        impl<'de> Visitor<'de> for TopLevelVisitor<'_> {
            type Value = Validated;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with unique keys")
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                visit_unique_map(map, self.0)
            }
        }

        deserializer.deserialize_map(TopLevelVisitor(self.0))
    }
}

struct StrictValueSeed<'a>(&'a mut bool);

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = Validated;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictValueVisitor<'a>(&'a mut bool);

        impl<'de> Visitor<'de> for StrictValueVisitor<'_> {
            type Value = Validated;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a non-float JSON value with unique object keys")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Validated)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Validated)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Validated)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Validated)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Validated)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element_seed(StrictValueSeed(self.0))?.is_some() {}
                Ok(Validated)
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                visit_unique_map(map, self.0)
            }
        }

        deserializer.deserialize_any(StrictValueVisitor(self.0))
    }
}

fn visit_unique_map<'de, A>(mut map: A, duplicate_found: &mut bool) -> Result<Validated, A::Error>
where
    A: MapAccess<'de>,
{
    let mut seen = BTreeSet::new();
    while let Some(key) = map.next_key::<String>()? {
        if !seen.insert(key) {
            *duplicate_found = true;
            return Err(de::Error::custom("duplicate JSON object key"));
        }
        let _: Validated = map.next_value_seed(StrictValueSeed(duplicate_found))?;
    }
    Ok(Validated)
}

fn deserialize_object<'de, T>(text: &'de str) -> Result<T, ProtocolError>
where
    T: Deserialize<'de>,
{
    serde_json::from_str::<JsonObject<T>>(text)
        .map(JsonObject::into_inner)
        .map_err(|_| ProtocolError::InvalidJson)
}

fn finalize_encoded_line(mut bytes: Vec<u8>) -> Result<Vec<u8>, ProtocolError> {
    if bytes.is_empty() || bytes.iter().any(|&b| is_forbidden_header_byte(b)) {
        return Err(ProtocolError::InvalidFraming);
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_HEADER_BYTES {
        return Err(ProtocolError::HeaderTooLarge);
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVaultStat {
    exists: bool,
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    sha256: NullableField<String>,
    size: u64,
    mtime: i64,
}

impl RawVaultStat {
    fn try_into_vault_stat(self) -> Result<VaultStat, ProtocolError> {
        let sha256_str = self.sha256.into_present_option()?;
        let sha256 = match sha256_str {
            Some(raw_hash) => Some(VaultHash::parse_hex(&raw_hash)?),
            None => None,
        };
        VaultStat::from_parts(self.exists, sha256, self.size, self.mtime)
    }
}

#[derive(Deserialize)]
struct ClientOpTag {
    op: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHello {
    #[serde(rename = "op")]
    _op: String,
    id: RequestId,
    v: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPing {
    #[serde(rename = "op")]
    _op: String,
    id: RequestId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVaultOp {
    #[serde(rename = "op")]
    _op: String,
    id: RequestId,
    vault: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPut {
    #[serde(rename = "op")]
    _op: String,
    id: RequestId,
    vault: String,
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    expected_sha256: NullableField<String>,
    body_bytes: u64,
}

/// Strictly parse a single `\n`-terminated client request header line (`kpwm-sync-v1`).
///
/// Enforces `<= MAX_HEADER_BYTES`, strict `\n` framing without control bytes, valid UTF-8,
/// JSON object structure, duplicate-key rejection at all nesting depths, `deny_unknown_fields`,
/// explicit `expected_sha256` presence on `put`, and domain validation for `VaultName`,
/// `VaultHash`, and `body_bytes`.
///
/// # Errors
/// Returns a static [`ProtocolError`] variant describing why the header line was rejected.
pub fn parse_client_request_line(line: &[u8]) -> Result<ClientRequest, ProtocolError> {
    let text = validate_header_line_utf8(line)?;
    verify_strict_json_object(text)?;

    let tag: ClientOpTag = deserialize_object(text)?;
    match tag.op.as_str() {
        "hello" => {
            let raw: RawHello = deserialize_object(text)?;
            Ok(ClientRequest::Hello {
                id: raw.id,
                v: raw.v,
            })
        }
        "ping" => {
            let raw: RawPing = deserialize_object(text)?;
            Ok(ClientRequest::Ping { id: raw.id })
        }
        "stat" => {
            let raw: RawVaultOp = deserialize_object(text)?;
            Ok(ClientRequest::Stat {
                id: raw.id,
                vault: VaultName::parse(&raw.vault)?,
            })
        }
        "get" => {
            let raw: RawVaultOp = deserialize_object(text)?;
            Ok(ClientRequest::Get {
                id: raw.id,
                vault: VaultName::parse(&raw.vault)?,
            })
        }
        "put" => {
            let raw: RawPut = deserialize_object(text)?;
            let vault = VaultName::parse(&raw.vault)?;
            let expected_sha256 = match raw.expected_sha256.into_present_option()? {
                Some(raw_hash) => Some(VaultHash::parse_hex(&raw_hash)?),
                None => None,
            };
            let body_bytes = BodyBytes::new(raw.body_bytes)?;
            Ok(ClientRequest::Put {
                id: raw.id,
                vault,
                expected_sha256,
                body_bytes,
            })
        }
        "subscribe" => {
            let raw: RawVaultOp = deserialize_object(text)?;
            Ok(ClientRequest::Subscribe {
                id: raw.id,
                vault: VaultName::parse(&raw.vault)?,
            })
        }
        "unsubscribe" => {
            let raw: RawVaultOp = deserialize_object(text)?;
            Ok(ClientRequest::Unsubscribe {
                id: raw.id,
                vault: VaultName::parse(&raw.vault)?,
            })
        }
        _ => Err(ProtocolError::UnknownOperation),
    }
}

#[derive(Deserialize)]
struct ServerKindTag {
    event: Option<String>,
    ok: Option<bool>,
    #[serde(rename = "type")]
    response_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHelloOk {
    id: RequestId,
    #[serde(rename = "ok")]
    _ok: bool,
    #[serde(rename = "type")]
    _response_type: String,
    v: u32,
    server_version: String,
    max_vault_bytes: u64,
    features: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdOk {
    id: RequestId,
    #[serde(rename = "ok")]
    _ok: bool,
    #[serde(rename = "type")]
    _response_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStatOk {
    id: RequestId,
    #[serde(rename = "ok")]
    _ok: bool,
    #[serde(rename = "type")]
    _response_type: String,
    stat: JsonObject<RawVaultStat>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGetOk {
    id: RequestId,
    #[serde(rename = "ok")]
    _ok: bool,
    #[serde(rename = "type")]
    _response_type: String,
    sha256: String,
    size: u64,
    mtime: i64,
    body_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawError {
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    id: NullableField<RequestId>,
    #[serde(rename = "ok")]
    _ok: bool,
    error: ErrorCode,
    message: String,
    #[serde(default, deserialize_with = "deserialize_present_nullable")]
    current: NullableField<JsonObject<RawVaultStat>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChanged {
    #[serde(rename = "event")]
    _event: String,
    vault: String,
    stat: JsonObject<RawVaultStat>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeartbeat {
    #[serde(rename = "event")]
    _event: String,
}

/// Strictly parse a single `\n`-terminated server response or push event header line (`kpwm-sync-v1`).
///
/// Enforces the exact same framing, UTF-8, duplicate-key, object-only, and `deny_unknown_fields`
/// guarantees as [`parse_client_request_line`], plus domain validation for `HelloOk`, `VaultStat`,
/// `GetOk` (`size == body_bytes`), `Error` (`conflict` <=> `current`), and `Changed`.
///
/// # Errors
/// Returns a static [`ProtocolError`] variant describing why the server header line was rejected.
pub fn parse_server_message_line(line: &[u8]) -> Result<ServerMessage, ProtocolError> {
    let text = validate_header_line_utf8(line)?;
    verify_strict_json_object(text)?;

    let tag: ServerKindTag = deserialize_object(text)?;
    match (tag.event.as_deref(), tag.ok, tag.response_type.as_deref()) {
        (Some(event), None, None) => parse_server_event(event, text),
        (None, Some(true), Some(resp_type)) => parse_server_ok_response(resp_type, text),
        (None, Some(false), None) => parse_server_error_response(text),
        _ => Err(ProtocolError::InvalidJson),
    }
}

fn parse_server_event(event: &str, text: &str) -> Result<ServerMessage, ProtocolError> {
    match event {
        "changed" => {
            let raw: RawChanged = deserialize_object(text)?;
            let vault = VaultName::parse(&raw.vault)?;
            let stat = raw.stat.into_inner().try_into_vault_stat()?;
            Ok(ServerMessage::Changed { vault, stat })
        }
        "heartbeat" => {
            let _raw: RawHeartbeat = deserialize_object(text)?;
            Ok(ServerMessage::Heartbeat)
        }
        _ => Err(ProtocolError::UnknownMessageKind),
    }
}

fn parse_server_ok_response(resp_type: &str, text: &str) -> Result<ServerMessage, ProtocolError> {
    match resp_type {
        "hello" => {
            let raw: RawHelloOk = deserialize_object(text)?;
            if raw.v != PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion);
            }
            validate_server_version(&raw.server_version)?;
            let max_vault_bytes = BodyBytes::new(raw.max_vault_bytes)?;
            validate_features(&raw.features)?;
            Ok(ServerMessage::HelloOk {
                id: raw.id,
                v: raw.v,
                server_version: raw.server_version,
                max_vault_bytes,
                features: raw.features,
            })
        }
        "pong" => {
            let raw: RawIdOk = deserialize_object(text)?;
            Ok(ServerMessage::Pong { id: raw.id })
        }
        "stat" => {
            let raw: RawStatOk = deserialize_object(text)?;
            let stat = raw.stat.into_inner().try_into_vault_stat()?;
            Ok(ServerMessage::StatOk { id: raw.id, stat })
        }
        "unsubscribe" => {
            let raw: RawIdOk = deserialize_object(text)?;
            Ok(ServerMessage::UnsubscribeOk { id: raw.id })
        }
        "get" => {
            let raw: RawGetOk = deserialize_object(text)?;
            let sha256 = VaultHash::parse_hex(&raw.sha256)?;
            let body_bytes = BodyBytes::new(raw.body_bytes)?;
            if raw.size != body_bytes.get() {
                return Err(ProtocolError::InconsistentBodySize);
            }
            Ok(ServerMessage::GetOk {
                id: raw.id,
                sha256,
                mtime: raw.mtime,
                body_bytes,
            })
        }
        _ => Err(ProtocolError::UnknownMessageKind),
    }
}

fn parse_server_error_response(text: &str) -> Result<ServerMessage, ProtocolError> {
    let raw: RawError = deserialize_object(text)?;
    let id = raw.id.into_present_option()?;
    validate_error_message(&raw.message)?;
    let current = match (raw.error, raw.current) {
        (ErrorCode::Conflict, NullableField::Value(raw_stat)) => {
            Some(raw_stat.into_inner().try_into_vault_stat()?)
        }
        (ErrorCode::Conflict, NullableField::Missing | NullableField::Null) => {
            return Err(ProtocolError::InvalidErrorPayload);
        }
        (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            NullableField::Missing,
        ) => None,
        (
            ErrorCode::BadRequest
            | ErrorCode::UnsupportedVersion
            | ErrorCode::InvalidVaultName
            | ErrorCode::NotFound
            | ErrorCode::TooLarge
            | ErrorCode::InvalidKdbx
            | ErrorCode::InternalError,
            NullableField::Null | NullableField::Value(_),
        ) => return Err(ProtocolError::InvalidErrorPayload),
    };
    Ok(ServerMessage::Error {
        id,
        error: raw.error,
        message: raw.message,
        current,
    })
}

/// Encode a [`ClientRequest`] as a canonical single-line UTF-8 JSON header terminated by `\n`,
/// verified to be `<= MAX_HEADER_BYTES`.
///
/// # Errors
/// Returns [`ProtocolError`] if serialization fails or the resulting line exceeds [`MAX_HEADER_BYTES`].
pub fn encode_client_request_line(request: &ClientRequest) -> Result<Vec<u8>, ProtocolError> {
    #[derive(Serialize)]
    struct WireHello {
        op: &'static str,
        id: RequestId,
        v: u32,
    }

    #[derive(Serialize)]
    struct WirePing {
        op: &'static str,
        id: RequestId,
    }

    #[derive(Serialize)]
    struct WireVaultOp<'a> {
        op: &'static str,
        id: RequestId,
        vault: &'a VaultName,
    }

    #[derive(Serialize)]
    struct WirePut<'a> {
        op: &'static str,
        id: RequestId,
        vault: &'a VaultName,
        expected_sha256: Option<VaultHash>,
        body_bytes: BodyBytes,
    }

    let encoded = match request {
        ClientRequest::Hello { id, v } => serde_json::to_vec(&WireHello {
            op: "hello",
            id: *id,
            v: *v,
        }),
        ClientRequest::Ping { id } => serde_json::to_vec(&WirePing {
            op: "ping",
            id: *id,
        }),
        ClientRequest::Stat { id, vault } => serde_json::to_vec(&WireVaultOp {
            op: "stat",
            id: *id,
            vault,
        }),
        ClientRequest::Get { id, vault } => serde_json::to_vec(&WireVaultOp {
            op: "get",
            id: *id,
            vault,
        }),
        ClientRequest::Put {
            id,
            vault,
            expected_sha256,
            body_bytes,
        } => serde_json::to_vec(&WirePut {
            op: "put",
            id: *id,
            vault,
            expected_sha256: *expected_sha256,
            body_bytes: *body_bytes,
        }),
        ClientRequest::Subscribe { id, vault } => serde_json::to_vec(&WireVaultOp {
            op: "subscribe",
            id: *id,
            vault,
        }),
        ClientRequest::Unsubscribe { id, vault } => serde_json::to_vec(&WireVaultOp {
            op: "unsubscribe",
            id: *id,
            vault,
        }),
    }
    .map_err(|_| ProtocolError::InvalidJson)?;

    finalize_encoded_line(encoded)
}

#[derive(Serialize)]
struct WireHelloOk<'a> {
    id: RequestId,
    ok: bool,
    #[serde(rename = "type")]
    response_type: &'static str,
    v: u32,
    server_version: &'a str,
    max_vault_bytes: BodyBytes,
    features: &'a [String],
}

#[derive(Serialize)]
struct WireIdOk {
    id: RequestId,
    ok: bool,
    #[serde(rename = "type")]
    response_type: &'static str,
}

#[derive(Serialize)]
struct WireStatOk {
    id: RequestId,
    ok: bool,
    #[serde(rename = "type")]
    response_type: &'static str,
    stat: VaultStat,
}

#[derive(Serialize)]
struct WireGetOk {
    id: RequestId,
    ok: bool,
    #[serde(rename = "type")]
    response_type: &'static str,
    sha256: VaultHash,
    size: u64,
    mtime: i64,
    body_bytes: BodyBytes,
}

#[derive(Serialize)]
struct WireError<'a> {
    id: Option<RequestId>,
    ok: bool,
    error: ErrorCode,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<VaultStat>,
}

#[derive(Serialize)]
struct WireChanged<'a> {
    event: &'static str,
    vault: &'a VaultName,
    stat: VaultStat,
}

#[derive(Serialize)]
struct WireHeartbeat {
    event: &'static str,
}

/// Encode a [`ServerMessage`] as a canonical single-line UTF-8 JSON header terminated by `\n`,
/// validating all domain invariants (`HelloOk` `v`/`server_version`/`features`, `Error` `message`
/// and `conflict`/`current` pairing) and verifying total length `<= MAX_HEADER_BYTES`.
///
/// # Errors
/// Returns [`ProtocolError`] if any field violates `kpwm-sync-v1` invariants or the line exceeds
/// [`MAX_HEADER_BYTES`].
pub fn encode_server_message_line(message: &ServerMessage) -> Result<Vec<u8>, ProtocolError> {
    let encoded = match message {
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
            serde_json::to_vec(&WireHelloOk {
                id: *id,
                ok: true,
                response_type: "hello",
                v: *v,
                server_version,
                max_vault_bytes: *max_vault_bytes,
                features,
            })
        }
        ServerMessage::Pong { id } => serde_json::to_vec(&WireIdOk {
            id: *id,
            ok: true,
            response_type: "pong",
        }),
        ServerMessage::StatOk { id, stat } => serde_json::to_vec(&WireStatOk {
            id: *id,
            ok: true,
            response_type: "stat",
            stat: *stat,
        }),
        ServerMessage::UnsubscribeOk { id } => serde_json::to_vec(&WireIdOk {
            id: *id,
            ok: true,
            response_type: "unsubscribe",
        }),
        ServerMessage::GetOk {
            id,
            sha256,
            mtime,
            body_bytes,
        } => serde_json::to_vec(&WireGetOk {
            id: *id,
            ok: true,
            response_type: "get",
            sha256: *sha256,
            size: body_bytes.get(),
            mtime: *mtime,
            body_bytes: *body_bytes,
        }),
        ServerMessage::Error {
            id,
            error,
            message: err_msg,
            current,
        } => {
            validate_error_message(err_msg)?;
            let expected_current = matches!(error, ErrorCode::Conflict);
            if current.is_some() != expected_current {
                return Err(ProtocolError::InvalidErrorPayload);
            }
            serde_json::to_vec(&WireError {
                id: *id,
                ok: false,
                error: *error,
                message: err_msg,
                current: *current,
            })
        }
        ServerMessage::Changed { vault, stat } => serde_json::to_vec(&WireChanged {
            event: "changed",
            vault,
            stat: *stat,
        }),
        ServerMessage::Heartbeat => serde_json::to_vec(&WireHeartbeat { event: "heartbeat" }),
    }
    .map_err(|_| ProtocolError::InvalidJson)?;

    finalize_encoded_line(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_object_wrapper_reports_expected_type_for_non_objects() {
        for bad in ["[]", r#"["hi"]"#, "null", "true", "42", r#""hi""#] {
            let err = serde_json::from_str::<JsonObject<RawPing>>(bad).unwrap_err();
            assert!(
                err.to_string().contains("a JSON object"),
                "unexpected error for {bad}: {err}"
            );
        }
    }

    #[test]
    fn strict_json_visitors_report_expected_messages() {
        let mut dup = false;
        let mut de = serde_json::Deserializer::from_str("[]");
        let err = TopLevelObjectSeed(&mut dup)
            .deserialize(&mut de)
            .unwrap_err();
        assert!(
            err.to_string().contains("a JSON object with unique keys"),
            "unexpected top-level error: {err}"
        );

        let mut dup_val = false;
        let mut de_val = serde_json::Deserializer::from_str("1.5");
        let err_val = StrictValueSeed(&mut dup_val)
            .deserialize(&mut de_val)
            .unwrap_err();
        assert!(
            err_val
                .to_string()
                .contains("a non-float JSON value with unique object keys"),
            "unexpected value error: {err_val}"
        );
    }

    #[test]
    fn verify_strict_json_object_detects_nested_duplicates_inside_arrays() {
        assert_eq!(
            verify_strict_json_object(r#"{"a":[{"k":1,"k":2}]}"#),
            Err(ProtocolError::DuplicateKey)
        );
        assert_eq!(
            verify_strict_json_object(r#"{"a":[{"k":1,"m":2}]}"#),
            Ok(())
        );
    }

    #[test]
    fn finalize_encoded_line_enforces_control_bytes_and_exact_header_limit() {
        assert_eq!(
            finalize_encoded_line(Vec::new()),
            Err(ProtocolError::InvalidFraming)
        );
        for forbidden in [0x00_u8, 0x09, 0x0A, 0x0D, 0x1F, 0x7F] {
            assert_eq!(
                finalize_encoded_line(vec![b'{', forbidden, b'}']),
                Err(ProtocolError::InvalidFraming)
            );
        }

        let max_payload = vec![b'a'; MAX_HEADER_BYTES - 1];
        let encoded = finalize_encoded_line(max_payload).unwrap();
        assert_eq!(encoded.len(), MAX_HEADER_BYTES);
        assert_eq!(encoded.last(), Some(&b'\n'));

        let over_payload = vec![b'a'; MAX_HEADER_BYTES];
        assert_eq!(
            finalize_encoded_line(over_payload),
            Err(ProtocolError::HeaderTooLarge)
        );
    }
}
