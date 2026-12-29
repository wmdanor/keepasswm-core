#!/usr/bin/env python3
"""Strict JSON schema and fixture-integrity validator for shared cases.

Validates:
- cases/merge/*.json: JSON syntax (rejecting duplicate keys), required/allowed fields,
  canonical UUID/digest/timestamp/size formats, source reference integrity,
  structural invariants, and kpwm-entry-digest-v1 / kpwm-entry-size-v1 consistency.
- cases/sync-protocol/*.json: JSON syntax (rejecting duplicate keys), exact fixture
  schemas, allowed operation/kind/error labels, hex/padded-line fixture integrity, and
  unique vector IDs.

Contains NO merge or protocol runtime implementation logic.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_DIR = REPO_ROOT / "cases" / "merge"
SYNC_PROTOCOL_CASES_DIR = REPO_ROOT / "cases" / "sync-protocol"

HEX32_RE = re.compile(r"\A[0-9a-f]{32}\Z")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
EVEN_HEX_RE = re.compile(r"\A(?:[0-9a-f]{2})*\Z")

SYNC_PROTOCOL_MAX_HEADER_BYTES = 16_384
SYNC_PROTOCOL_MIN_KDBX_BYTES = 12
SYNC_PROTOCOL_MAX_VAULT_BYTES = 67_108_864
SYNC_PROTOCOL_OPS = frozenset({"hello", "ping", "stat", "get", "put", "subscribe", "unsubscribe"})
SYNC_PROTOCOL_SERVER_KINDS = frozenset(
    {"hello_ok", "pong", "stat_ok", "unsubscribe_ok", "get_ok", "error", "changed", "heartbeat"}
)
SYNC_PROTOCOL_CLIENT_ERRORS = frozenset(
    {
        "header_too_large",
        "invalid_framing",
        "invalid_utf8",
        "duplicate_key",
        "invalid_json",
        "unknown_operation",
        "invalid_vault_name",
        "invalid_vault_hash",
        "body_too_small",
        "body_too_large",
    }
)
SYNC_PROTOCOL_SERVER_ERRORS = frozenset(
    {
        "header_too_large",
        "invalid_framing",
        "invalid_utf8",
        "duplicate_key",
        "invalid_json",
        "unknown_message_kind",
        "unsupported_version",
        "invalid_vault_name",
        "invalid_vault_hash",
        "body_too_small",
        "body_too_large",
        "inconsistent_body_size",
        "invalid_vault_stat",
        "invalid_server_version",
        "invalid_feature_list",
        "invalid_error_message",
        "invalid_error_payload",
    }
)

MIN_TIME = -62135596800  # 0001-01-01T00:00:00Z
MAX_TIME = 253402300799  # 9999-12-31T23:59:59Z
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1

STANDARD_STRING_KEYS = frozenset({"Notes", "Password", "Title", "URL", "UserName"})
VOLATILE_CUSTOM_DATA_KEYS = frozenset({"_LAST_MODIFIED", "KPXC_RANDOM_SLUG"})
ASCII_WS = " \t\n\r\v\f"
DIGEST_DOMAIN_SEPARATOR = b"kpwm-entry-digest-v1\x00"
GOLDEN_DIGEST_V1 = "bd688e9cec8de21e2e7ff2466ee3ce920afe50dd936202ff815c45f3ee024246"
GOLDEN_SIZE_V1 = 160

ALLOWED_CONTENT_KEYS = frozenset(
    {
        "title",
        "username",
        "password",
        "url",
        "notes",
        "custom_strings",
        "protected_strings",
        "binaries",
        "tags",
        "override_url",
        "expires",
        "expiry_time",
        "icon_id",
        "custom_icon_uuid",
        "foreground_color",
        "background_color",
        "auto_type",
        "custom_data",
        "exclude_from_reports",
    }
)


class ValidationError(Exception):
    pass


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_bool(v: Any) -> bool:
    return isinstance(v, bool)


def _load_strict_json_object(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if not raw.endswith(b"\n"):
        raise ValidationError(f"{path.name}: missing trailing newline")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{path.name}: invalid UTF-8: {exc}") from exc

    def no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValidationError(f"{path.name}: duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    try:
        data = json.loads(text, object_pairs_hook=no_dup_pairs)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{path.name}: malformed JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValidationError(f"{path.name}: top-level value must be a JSON object")
    return data


def _require_exact_keys(obj: dict[str, Any], expected: set[str], ctx: str) -> None:
    keys = set(obj.keys())
    missing = expected - keys
    extra = keys - expected
    if missing:
        raise ValidationError(f"{ctx}: missing required keys {sorted(missing)}")
    if extra:
        raise ValidationError(f"{ctx}: unexpected keys {sorted(extra)}")


def _check_entry_id(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not HEX32_RE.match(value):
        raise ValidationError(f"{ctx}: invalid entry id {value!r} (expected 32 lowercase hex)")
    return value


def _check_digest(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.match(value):
        raise ValidationError(f"{ctx}: invalid digest {value!r} (expected 64 lowercase hex)")
    return value


def _check_time(value: Any, ctx: str) -> int:
    if not _is_int(value) or value < MIN_TIME or value > MAX_TIME:
        raise ValidationError(f"{ctx}: invalid time {value!r} (must be int in [{MIN_TIME}, {MAX_TIME}])")
    return value


def _check_size(value: Any, ctx: str) -> int:
    if not _is_int(value) or value < 0 or value > U64_MAX:
        raise ValidationError(f"{ctx}: invalid size {value!r} (must be uint64)")
    return value


def _check_limits(obj: Any, ctx: str) -> tuple[int, int]:
    if not isinstance(obj, dict):
        raise ValidationError(f"{ctx}: limits must be an object")
    _require_exact_keys(obj, {"history_max_items", "history_max_size"}, ctx)
    max_items = obj["history_max_items"]
    max_size = obj["history_max_size"]
    if not _is_int(max_items) or max_items < -1 or max_items > I64_MAX:
        raise ValidationError(
            f"{ctx}.history_max_items: must be int64 in [-1, {I64_MAX}], got {max_items!r}"
        )
    if not _is_int(max_size) or max_size < -1 or max_size > I64_MAX:
        raise ValidationError(
            f"{ctx}.history_max_size: must be int64 in [-1, {I64_MAX}], got {max_size!r}"
        )
    return max_items, max_size


_XML_INVALID_CHARS_TABLE = str.maketrans(
    "",
    "",
    "".join(chr(c) for c in range(0x20) if c not in (0x09, 0x0A, 0x0D)) + "\ufffe\uffff",
)


def _normalize_newlines_utf8(text: str) -> bytes:
    cleaned = text.translate(_XML_INVALID_CHARS_TABLE)
    return cleaned.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def _normalize_color_hex(color: str) -> str:
    t = color.strip(ASCII_WS)
    if len(t) == 7 and t[0] == "#" and all(c in "0123456789abcdefABCDEF" for c in t[1:]):
        return t.lower()
    return ""


def _validate_and_measure_content(entry_id: str, content: Any, ctx: str) -> tuple[str, int]:
    """Validate content schema and compute (kpwm-entry-digest-v1, kpwm-entry-size-v1)."""
    if not isinstance(content, dict):
        raise ValidationError(f"{ctx}: content must be an object")
    unknown = set(content.keys()) - ALLOWED_CONTENT_KEYS
    if unknown:
        raise ValidationError(f"{ctx}: unknown content keys {sorted(unknown)}")

    strings: dict[str, str] = {}
    for field, kdbx_key in (
        ("title", "Title"),
        ("username", "UserName"),
        ("password", "Password"),
        ("url", "URL"),
        ("notes", "Notes"),
    ):
        val = content.get(field, "")
        if not isinstance(val, str):
            raise ValidationError(f"{ctx}.{field}: must be string")
        strings[kdbx_key] = val

    custom_strings = content.get("custom_strings", {})
    if not isinstance(custom_strings, dict):
        raise ValidationError(f"{ctx}.custom_strings: must be object")
    for k, v in custom_strings.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValidationError(f"{ctx}.custom_strings: keys and values must be strings")
        if k in STANDARD_STRING_KEYS:
            raise ValidationError(f"{ctx}.custom_strings: must not include standard key {k!r}")
        strings[k] = v

    protected_strings = content.get("protected_strings", [])
    if not isinstance(protected_strings, list) or not all(isinstance(x, str) for x in protected_strings):
        raise ValidationError(f"{ctx}.protected_strings: must be list of strings")

    binaries_in = content.get("binaries", {})
    if not isinstance(binaries_in, dict):
        raise ValidationError(f"{ctx}.binaries: must be object")
    binaries: dict[str, bytes] = {}
    for name, b64 in binaries_in.items():
        if not isinstance(name, str) or not isinstance(b64, str):
            raise ValidationError(f"{ctx}.binaries: keys and base64 values must be strings")
        try:
            binaries[name] = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise ValidationError(f"{ctx}.binaries[{name!r}]: invalid base64: {exc}") from exc

    tags_in = content.get("tags", [])
    if not isinstance(tags_in, list) or not all(isinstance(t, str) for t in tags_in):
        raise ValidationError(f"{ctx}.tags: must be list of strings")
    canon_tags = sorted(
        {
            _normalize_newlines_utf8(t.strip(ASCII_WS))
            for t in tags_in
            if t.strip(ASCII_WS)
        }
    )

    override_url = content.get("override_url", "")
    if not isinstance(override_url, str):
        raise ValidationError(f"{ctx}.override_url: must be string")

    expires = content.get("expires", False)
    if not _is_bool(expires):
        raise ValidationError(f"{ctx}.expires: must be bool")
    expiry_time_raw = content.get("expiry_time", 0)
    if not _is_int(expiry_time_raw) or expiry_time_raw < I64_MIN or expiry_time_raw > I64_MAX:
        raise ValidationError(f"{ctx}.expiry_time: must be int64")
    if expires and (expiry_time_raw < MIN_TIME or expiry_time_raw > MAX_TIME):
        raise ValidationError(
            f"{ctx}.expiry_time: active expiry_time {expiry_time_raw!r} outside [{MIN_TIME}, {MAX_TIME}]"
        )
    expiry_time = expiry_time_raw if expires else 0

    icon_id = content.get("icon_id", 0)
    if not _is_int(icon_id) or icon_id < 0 or icon_id > 0xFFFFFFFF:
        raise ValidationError(f"{ctx}.icon_id: must be uint32")

    custom_icon_hex = content.get("custom_icon_uuid", "00" * 16)
    _check_entry_id(custom_icon_hex, f"{ctx}.custom_icon_uuid")
    custom_icon_bytes = bytes.fromhex(custom_icon_hex)
    effective_icon_id = 0 if any(b != 0 for b in custom_icon_bytes) else icon_id

    fg_raw = content.get("foreground_color", "")
    bg_raw = content.get("background_color", "")
    if not isinstance(fg_raw, str) or not isinstance(bg_raw, str):
        raise ValidationError(f"{ctx}: colors must be strings")
    fg = _normalize_color_hex(fg_raw)
    bg = _normalize_color_hex(bg_raw)

    auto_type = content.get("auto_type", {})
    if not isinstance(auto_type, dict):
        raise ValidationError(f"{ctx}.auto_type: must be object")
    at_unknown = set(auto_type.keys()) - {"enabled", "obfuscation", "default_sequence", "associations"}
    if at_unknown:
        raise ValidationError(f"{ctx}.auto_type: unknown keys {sorted(at_unknown)}")
    at_enabled = auto_type.get("enabled", True)
    if not _is_bool(at_enabled):
        raise ValidationError(f"{ctx}.auto_type.enabled: must be bool")
    at_obf = auto_type.get("obfuscation", 0)
    if not _is_int(at_obf) or at_obf < 0 or at_obf > 0xFFFFFFFF:
        raise ValidationError(f"{ctx}.auto_type.obfuscation: must be uint32")
    at_default_seq = auto_type.get("default_sequence", "")
    if not isinstance(at_default_seq, str):
        raise ValidationError(f"{ctx}.auto_type.default_sequence: must be string")
    at_assocs_in = auto_type.get("associations", [])
    if not isinstance(at_assocs_in, list):
        raise ValidationError(f"{ctx}.auto_type.associations: must be list")
    at_assocs: list[tuple[bytes, bytes]] = []
    for idx, assoc in enumerate(at_assocs_in):
        if not isinstance(assoc, dict):
            raise ValidationError(f"{ctx}.auto_type.associations[{idx}]: must be object")
        _require_exact_keys(assoc, {"window", "sequence"}, f"{ctx}.auto_type.associations[{idx}]")
        if not isinstance(assoc["window"], str) or not isinstance(assoc["sequence"], str):
            raise ValidationError(f"{ctx}.auto_type.associations[{idx}]: window/sequence must be strings")
        at_assocs.append(
            (_normalize_newlines_utf8(assoc["window"]), _normalize_newlines_utf8(assoc["sequence"]))
        )
    at_assocs.sort()

    custom_data_in = content.get("custom_data", {})
    if not isinstance(custom_data_in, dict):
        raise ValidationError(f"{ctx}.custom_data: must be object")
    custom_data: dict[str, str] = {}
    for k, v in custom_data_in.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValidationError(f"{ctx}.custom_data: keys and values must be strings")
        if k not in VOLATILE_CUSTOM_DATA_KEYS:
            custom_data[k] = v

    exclude_from_reports = content.get("exclude_from_reports", False)
    if not _is_bool(exclude_from_reports):
        raise ValidationError(f"{ctx}.exclude_from_reports: must be bool")

    # Compute kpwm-entry-digest-v1
    h = hashlib.sha256()

    def add_bytes(b: bytes) -> None:
        h.update(struct.pack(">I", len(b)))
        if b:
            h.update(b)

    h.update(DIGEST_DOMAIN_SEPARATOR)
    h.update(bytes.fromhex(entry_id))

    str_items = sorted(
        ((k.encode("utf-8"), _normalize_newlines_utf8(v)) for k, v in strings.items()),
        key=lambda x: x[0],
    )
    h.update(struct.pack(">I", len(str_items)))
    for k_b, v_b in str_items:
        add_bytes(k_b)
        add_bytes(v_b)

    bin_items = sorted(((n.encode("utf-8"), d) for n, d in binaries.items()), key=lambda x: x[0])
    h.update(struct.pack(">I", len(bin_items)))
    for n_b, d_b in bin_items:
        add_bytes(n_b)
        add_bytes(d_b)

    h.update(struct.pack(">I", len(canon_tags)))
    for t_b in canon_tags:
        add_bytes(t_b)

    override_b = _normalize_newlines_utf8(override_url)
    add_bytes(override_b)

    h.update(struct.pack(">Bq", 1 if expires else 0, expiry_time))
    h.update(struct.pack(">I", effective_icon_id))
    h.update(custom_icon_bytes)

    add_bytes(_normalize_newlines_utf8(fg))
    add_bytes(_normalize_newlines_utf8(bg))

    default_seq_b = _normalize_newlines_utf8(at_default_seq)
    h.update(struct.pack(">BI", 1 if at_enabled else 0, at_obf))
    add_bytes(default_seq_b)
    h.update(struct.pack(">I", len(at_assocs)))
    for w_b, s_b in at_assocs:
        add_bytes(w_b)
        add_bytes(s_b)

    cd_items = sorted(
        ((k.encode("utf-8"), _normalize_newlines_utf8(v)) for k, v in custom_data.items()),
        key=lambda x: x[0],
    )
    h.update(struct.pack(">I", len(cd_items)))
    for k_b, v_b in cd_items:
        add_bytes(k_b)
        add_bytes(v_b)

    # Compute kpwm-entry-size-v1
    size = (
        sum(len(k_b) + len(v_b) for k_b, v_b in str_items)
        + sum(len(n_b) + len(d_b) for n_b, d_b in bin_items)
        + sum(len(t_b) for t_b in canon_tags)
        + len(override_b)
        + len(default_seq_b)
        + sum(len(w_b) + len(s_b) for w_b, s_b in at_assocs)
        + sum(len(k_b) + len(v_b) for k_b, v_b in cd_items)
    )

    return h.hexdigest(), size


def _validate_input_revision(
    entry_id: str, rev: Any, ctx: str, digest_sizes: dict[str, int]
) -> tuple[int, str, int]:
    if not isinstance(rev, dict):
        raise ValidationError(f"{ctx}: revision must be an object")
    _require_exact_keys(rev, {"time", "digest", "size", "content"}, ctx)
    t = _check_time(rev["time"], f"{ctx}.time")
    d = _check_digest(rev["digest"], f"{ctx}.digest")
    s = _check_size(rev["size"], f"{ctx}.size")
    calc_d, calc_s = _validate_and_measure_content(entry_id, rev["content"], f"{ctx}.content")
    if calc_d != d:
        raise ValidationError(f"{ctx}: digest mismatch (file has {d}, content hashes to {calc_d})")
    if calc_s != s:
        raise ValidationError(f"{ctx}: size mismatch (file has {s}, content measures {calc_s})")
    if d in digest_sizes and digest_sizes[d] != s:
        raise ValidationError(f"{ctx}: inconsistent size for digest {d}")
    digest_sizes[d] = s
    return t, d, s


def _validate_side_entry(
    entry_id: str, side: Any, ctx: str, digest_sizes: dict[str, int]
) -> dict[str, Any]:
    if not isinstance(side, dict):
        raise ValidationError(f"{ctx}: side entry must be an object or null")
    _require_exact_keys(side, {"current", "history"}, ctx)
    cur = _validate_input_revision(entry_id, side["current"], f"{ctx}.current", digest_sizes)
    if not isinstance(side["history"], list):
        raise ValidationError(f"{ctx}.history: must be a list")
    hist = [
        _validate_input_revision(entry_id, h, f"{ctx}.history[{i}]", digest_sizes)
        for i, h in enumerate(side["history"])
    ]
    return {"current": cur, "history": hist}


def _validate_deleted_list(items: Any, ctx: str) -> dict[str, int]:
    if not isinstance(items, list):
        raise ValidationError(f"{ctx}: must be a list")
    seen: dict[str, int] = {}
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValidationError(f"{ctx}[{i}]: must be an object")
        _require_exact_keys(item, {"id", "time"}, f"{ctx}[{i}]")
        eid = _check_entry_id(item["id"], f"{ctx}[{i}].id")
        t = _check_time(item["time"], f"{ctx}[{i}].time")
        if eid in seen:
            raise ValidationError(f"{ctx}[{i}]: duplicate deleted id {eid}")
        seen[eid] = t
    return seen


def validate_fingerprints(path: Path) -> int:
    data = _load_strict_json_object(path)
    _require_exact_keys(
        data, {"rules", "kind", "digest_spec", "size_spec", "vectors"}, path.name
    )
    if data["rules"] != 1 or not _is_int(data["rules"]):
        raise ValidationError(f"{path.name}: rules must be 1")
    if data["kind"] != "fingerprints":
        raise ValidationError(f"{path.name}: kind must be 'fingerprints'")
    if data["digest_spec"] != "kpwm-entry-digest-v1":
        raise ValidationError(f"{path.name}: unexpected digest_spec")
    if data["size_spec"] != "kpwm-entry-size-v1":
        raise ValidationError(f"{path.name}: unexpected size_spec")
    vectors = data["vectors"]
    if not isinstance(vectors, list) or not vectors:
        raise ValidationError(f"{path.name}: vectors must be a non-empty list")

    seen_ids: set[str] = set()
    found_golden = False
    for i, vec in enumerate(vectors):
        ctx = f"{path.name}:vectors[{i}]"
        if not isinstance(vec, dict):
            raise ValidationError(f"{ctx}: must be an object")
        _require_exact_keys(
            vec,
            {"id", "description", "entry_id", "content", "expected_digest", "expected_size"},
            ctx,
        )
        vid = vec["id"]
        if not isinstance(vid, str) or not vid:
            raise ValidationError(f"{ctx}.id: must be non-empty string")
        if vid in seen_ids:
            raise ValidationError(f"{ctx}.id: duplicate vector id {vid!r}")
        seen_ids.add(vid)
        if not isinstance(vec["description"], str) or not vec["description"]:
            raise ValidationError(f"{ctx}.description: must be non-empty string")
        eid = _check_entry_id(vec["entry_id"], f"{ctx}.entry_id")
        exp_d = _check_digest(vec["expected_digest"], f"{ctx}.expected_digest")
        exp_s = _check_size(vec["expected_size"], f"{ctx}.expected_size")
        calc_d, calc_s = _validate_and_measure_content(eid, vec["content"], f"{ctx}.content")
        if calc_d != exp_d:
            raise ValidationError(f"{ctx}: expected_digest {exp_d} != computed {calc_d}")
        if calc_s != exp_s:
            raise ValidationError(f"{ctx}: expected_size {exp_s} != computed {calc_s}")
        if vid == "golden_v1":
            if exp_d != GOLDEN_DIGEST_V1 or exp_s != GOLDEN_SIZE_V1:
                raise ValidationError(f"{ctx}: golden_v1 must match canonical golden digest & size")
            found_golden = True

    if not found_golden:
        raise ValidationError(f"{path.name}: missing required 'golden_v1' vector")
    return len(vectors)


def _validate_source_ref(
    ref: Any, side_map: dict[str, dict[str, Any] | None], exp_digest: str, exp_size: int, ctx: str
) -> None:
    if not isinstance(ref, dict):
        raise ValidationError(f"{ctx}: source must be an object")
    kind = ref.get("kind")
    side = ref.get("side")
    if side not in ("local", "remote"):
        raise ValidationError(f"{ctx}.side: must be 'local' or 'remote'")
    side_data = side_map[side]
    if side_data is None:
        raise ValidationError(f"{ctx}: references absent side {side!r}")

    if kind == "current":
        _require_exact_keys(ref, {"side", "kind"}, ctx)
        _, src_d, src_s = side_data["current"]
    elif kind == "history":
        _require_exact_keys(ref, {"side", "kind", "index"}, ctx)
        idx = ref["index"]
        if not _is_int(idx) or idx < 0 or idx >= len(side_data["history"]):
            raise ValidationError(f"{ctx}.index: out of bounds ({idx!r})")
        _, src_d, src_s = side_data["history"][idx]
    else:
        raise ValidationError(f"{ctx}.kind: must be 'current' or 'history'")

    if src_d != exp_digest or src_s != exp_size:
        raise ValidationError(
            f"{ctx}: referenced revision ({src_d}, {src_s}) != output ({exp_digest}, {exp_size})"
        )


def validate_two_device_case(path: Path, data: dict[str, Any]) -> None:
    _require_exact_keys(data, {"id", "description", "rules", "kind", "input", "expected"}, path.name)
    inp = data["input"]
    exp = data["expected"]
    if not isinstance(inp, dict) or not isinstance(exp, dict):
        raise ValidationError(f"{path.name}: input and expected must be objects")

    _require_exact_keys(
        inp,
        {"limits_local", "limits_remote", "entries", "deleted_local", "deleted_remote"},
        f"{path.name}:input",
    )
    _check_limits(inp["limits_local"], f"{path.name}:input.limits_local")
    _check_limits(inp["limits_remote"], f"{path.name}:input.limits_remote")

    del_local = _validate_deleted_list(inp["deleted_local"], f"{path.name}:input.deleted_local")
    del_remote = _validate_deleted_list(inp["deleted_remote"], f"{path.name}:input.deleted_remote")

    if not isinstance(inp["entries"], list):
        raise ValidationError(f"{path.name}:input.entries: must be a list")

    entry_sides: dict[str, dict[str, dict[str, Any] | None]] = {}
    for i, e in enumerate(inp["entries"]):
        ctx = f"{path.name}:input.entries[{i}]"
        if not isinstance(e, dict):
            raise ValidationError(f"{ctx}: must be an object")
        _require_exact_keys(e, {"id", "local", "remote"}, ctx)
        eid = _check_entry_id(e["id"], f"{ctx}.id")
        if eid in entry_sides:
            raise ValidationError(f"{ctx}: duplicate entry id {eid}")
        if e["local"] is None and e["remote"] is None:
            raise ValidationError(f"{ctx}: both local and remote are null")
        digest_sizes: dict[str, int] = {}
        local_parsed = (
            _validate_side_entry(eid, e["local"], f"{ctx}.local", digest_sizes)
            if e["local"] is not None
            else None
        )
        remote_parsed = (
            _validate_side_entry(eid, e["remote"], f"{ctx}.remote", digest_sizes)
            if e["remote"] is not None
            else None
        )
        if local_parsed is not None and eid in del_local:
            raise ValidationError(f"{ctx}: entry {eid} is both live on local and in deleted_local")
        if remote_parsed is not None and eid in del_remote:
            raise ValidationError(f"{ctx}: entry {eid} is both live on remote and in deleted_remote")
        entry_sides[eid] = {"local": local_parsed, "remote": remote_parsed}

    # Validate expected format & structural invariants (NO merge algorithm recomputation)
    _require_exact_keys(
        exp,
        {
            "effective_limits",
            "entries",
            "deleted",
            "local_changed",
            "remote_changed",
            "losing_edits_trimmed",
        },
        f"{path.name}:expected",
    )
    eff_items, eff_size = _check_limits(
        exp["effective_limits"], f"{path.name}:expected.effective_limits"
    )
    if not _is_bool(exp["local_changed"]) or not _is_bool(exp["remote_changed"]):
        raise ValidationError(f"{path.name}:expected: local_changed/remote_changed must be bool")
    if (
        not _is_int(exp["losing_edits_trimmed"])
        or exp["losing_edits_trimmed"] < 0
        or exp["losing_edits_trimmed"] > U64_MAX
    ):
        raise ValidationError(f"{path.name}:expected.losing_edits_trimmed: must be uint64")

    if not isinstance(exp["entries"], list):
        raise ValidationError(f"{path.name}:expected.entries: must be a list")
    out_entry_ids: list[str] = []
    for i, oe in enumerate(exp["entries"]):
        ctx = f"{path.name}:expected.entries[{i}]"
        if not isinstance(oe, dict):
            raise ValidationError(f"{ctx}: must be an object")
        _require_exact_keys(oe, {"id", "current", "history"}, ctx)
        eid = _check_entry_id(oe["id"], f"{ctx}.id")
        if eid not in entry_sides:
            raise ValidationError(f"{ctx}: output entry {eid} not present in input entries")
        out_entry_ids.append(eid)

        cur = oe["current"]
        if not isinstance(cur, dict):
            raise ValidationError(f"{ctx}.current: must be an object")
        _require_exact_keys(cur, {"source", "time", "digest", "size"}, f"{ctx}.current")
        cur_t = _check_time(cur["time"], f"{ctx}.current.time")
        cur_d = _check_digest(cur["digest"], f"{ctx}.current.digest")
        cur_s = _check_size(cur["size"], f"{ctx}.current.size")
        _validate_source_ref(cur["source"], entry_sides[eid], cur_d, cur_s, f"{ctx}.current.source")

        hist = oe["history"]
        if not isinstance(hist, list):
            raise ValidationError(f"{ctx}.history: must be a list")
        prev_t: int | None = None
        seen_digests: set[str] = set()
        total_size = 0
        for j, h in enumerate(hist):
            hctx = f"{ctx}.history[{j}]"
            if not isinstance(h, dict):
                raise ValidationError(f"{hctx}: must be an object")
            _require_exact_keys(h, {"source", "time", "digest", "size"}, hctx)
            ht = _check_time(h["time"], f"{hctx}.time")
            hd = _check_digest(h["digest"], f"{hctx}.digest")
            hs = _check_size(h["size"], f"{hctx}.size")
            _validate_source_ref(h["source"], entry_sides[eid], hd, hs, f"{hctx}.source")
            if ht >= cur_t:
                raise ValidationError(f"{hctx}: history time {ht} must be < current.time {cur_t}")
            if prev_t is not None and ht <= prev_t:
                raise ValidationError(f"{hctx}: history times must be strictly ascending ({ht} <= {prev_t})")
            if hd in seen_digests:
                raise ValidationError(f"{hctx}: duplicate history digest {hd}")
            seen_digests.add(hd)
            prev_t = ht
            total_size += hs

        if eff_items >= 0 and len(hist) > eff_items:
            raise ValidationError(f"{ctx}.history: length {len(hist)} exceeds effective_limits.history_max_items {eff_items}")
        if eff_size >= 0 and total_size > eff_size:
            raise ValidationError(f"{ctx}.history: total size {total_size} exceeds effective_limits.history_max_size {eff_size}")

    if out_entry_ids != sorted(out_entry_ids) or len(set(out_entry_ids)) != len(out_entry_ids):
        raise ValidationError(f"{path.name}:expected.entries: must be strictly sorted unique ids")

    _validate_deleted_list(exp["deleted"], f"{path.name}:expected.deleted")
    out_del_ids = [d["id"] for d in exp["deleted"]]
    if out_del_ids != sorted(out_del_ids):
        raise ValidationError(f"{path.name}:expected.deleted: must be sorted ascending by id")

    if set(out_entry_ids) & set(out_del_ids):
        raise ValidationError(f"{path.name}:expected: entry id present in both entries and deleted")

    all_input_ids = set(entry_sides) | set(del_local) | set(del_remote)
    if (set(out_entry_ids) | set(out_del_ids)) != all_input_ids:
        raise ValidationError(f"{path.name}:expected: output IDs do not cover exact input ID union")


def validate_three_device_case(path: Path, data: dict[str, Any]) -> None:
    _require_exact_keys(data, {"id", "description", "rules", "kind", "devices", "orders"}, path.name)
    devices = data["devices"]
    if not isinstance(devices, dict):
        raise ValidationError(f"{path.name}:devices: must be an object")
    _require_exact_keys(devices, {"a", "b", "c"}, f"{path.name}:devices")

    all_input_ids: set[str] = set()
    known_digests_by_entry: dict[str, set[str]] = {}
    digest_sizes_by_entry: dict[str, dict[str, int]] = {}

    for dev_name in ("a", "b", "c"):
        snap = devices[dev_name]
        ctx = f"{path.name}:devices.{dev_name}"
        if not isinstance(snap, dict):
            raise ValidationError(f"{ctx}: must be an object")
        _require_exact_keys(snap, {"limits", "entries", "deleted"}, ctx)
        _check_limits(snap["limits"], f"{ctx}.limits")
        del_map = _validate_deleted_list(snap["deleted"], f"{ctx}.deleted")
        all_input_ids.update(del_map.keys())
        if not isinstance(snap["entries"], list):
            raise ValidationError(f"{ctx}.entries: must be a list")
        seen_live: set[str] = set()
        for i, e in enumerate(snap["entries"]):
            ectx = f"{ctx}.entries[{i}]"
            if not isinstance(e, dict):
                raise ValidationError(f"{ectx}: must be an object")
            _require_exact_keys(e, {"id", "current", "history"}, ectx)
            eid = _check_entry_id(e["id"], f"{ectx}.id")
            if eid in seen_live:
                raise ValidationError(f"{ectx}: duplicate entry id {eid}")
            if eid in del_map:
                raise ValidationError(f"{ectx}: entry {eid} both live and deleted on {dev_name}")
            seen_live.add(eid)
            all_input_ids.add(eid)
            ds = digest_sizes_by_entry.setdefault(eid, {})
            cur = _validate_input_revision(eid, e["current"], f"{ectx}.current", ds)
            known_digests_by_entry.setdefault(eid, set()).add(cur[1])
            if not isinstance(e["history"], list):
                raise ValidationError(f"{ectx}.history: must be a list")
            for j, h in enumerate(e["history"]):
                hr = _validate_input_revision(eid, h, f"{ectx}.history[{j}]", ds)
                known_digests_by_entry[eid].add(hr[1])

    orders = data["orders"]
    if not isinstance(orders, list) or not orders:
        raise ValidationError(f"{path.name}:orders: must be a non-empty list")
    seen_order_names: set[str] = set()
    for oi, order in enumerate(orders):
        ctx = f"{path.name}:orders[{oi}]"
        if not isinstance(order, dict):
            raise ValidationError(f"{ctx}: must be an object")
        _require_exact_keys(order, {"name", "steps", "expected_final"}, ctx)
        name = order["name"]
        if not isinstance(name, str) or not name or name in seen_order_names:
            raise ValidationError(f"{ctx}.name: must be unique non-empty string")
        seen_order_names.add(name)

        steps = order["steps"]
        if not isinstance(steps, list) or not steps:
            raise ValidationError(f"{ctx}.steps: must be non-empty list")
        for si, pair in enumerate(steps):
            if (
                not isinstance(pair, list)
                or len(pair) != 2
                or pair[0] not in ("a", "b", "c")
                or pair[1] not in ("a", "b", "c")
                or pair[0] == pair[1]
            ):
                raise ValidationError(f"{ctx}.steps[{si}]: invalid sync pair {pair!r}")

        ef = order["expected_final"]
        if not isinstance(ef, dict):
            raise ValidationError(f"{ctx}.expected_final: must be object")
        _require_exact_keys(ef, {"effective_limits", "entries", "deleted"}, f"{ctx}.expected_final")
        eff_items, eff_size = _check_limits(
            ef["effective_limits"], f"{ctx}.expected_final.effective_limits"
        )
        if not isinstance(ef["entries"], list):
            raise ValidationError(f"{ctx}.expected_final.entries: must be list")
        out_entry_ids: list[str] = []
        for ei, oe in enumerate(ef["entries"]):
            ectx = f"{ctx}.expected_final.entries[{ei}]"
            if not isinstance(oe, dict):
                raise ValidationError(f"{ectx}: must be object")
            _require_exact_keys(oe, {"id", "current", "history"}, ectx)
            eid = _check_entry_id(oe["id"], f"{ectx}.id")
            out_entry_ids.append(eid)
            known = known_digests_by_entry.get(eid, set())
            known_sizes = digest_sizes_by_entry.get(eid, {})

            cur = oe["current"]
            if not isinstance(cur, dict):
                raise ValidationError(f"{ectx}.current: must be object")
            _require_exact_keys(cur, {"time", "digest", "size"}, f"{ectx}.current")
            cur_t = _check_time(cur["time"], f"{ectx}.current.time")
            cur_d = _check_digest(cur["digest"], f"{ectx}.current.digest")
            cur_s = _check_size(cur["size"], f"{ectx}.current.size")
            if cur_d not in known:
                raise ValidationError(f"{ectx}.current: digest {cur_d} not present in any input device")
            if known_sizes.get(cur_d) != cur_s:
                raise ValidationError(f"{ectx}.current: size {cur_s} != input size {known_sizes.get(cur_d)}")

            hist = oe["history"]
            if not isinstance(hist, list):
                raise ValidationError(f"{ectx}.history: must be list")
            prev_t: int | None = None
            seen_d: set[str] = set()
            total_s = 0
            for hi, h in enumerate(hist):
                hctx = f"{ectx}.history[{hi}]"
                if not isinstance(h, dict):
                    raise ValidationError(f"{hctx}: must be object")
                _require_exact_keys(h, {"time", "digest", "size"}, hctx)
                ht = _check_time(h["time"], f"{hctx}.time")
                hd = _check_digest(h["digest"], f"{hctx}.digest")
                hs = _check_size(h["size"], f"{hctx}.size")
                if hd not in known:
                    raise ValidationError(f"{hctx}: digest {hd} not present in any input device")
                if known_sizes.get(hd) != hs:
                    raise ValidationError(f"{hctx}: size {hs} != input size {known_sizes.get(hd)}")
                if ht >= cur_t:
                    raise ValidationError(f"{hctx}: time {ht} >= current.time {cur_t}")
                if prev_t is not None and ht <= prev_t:
                    raise ValidationError(f"{hctx}: history times must be strictly ascending")
                if hd in seen_d:
                    raise ValidationError(f"{hctx}: duplicate history digest {hd}")
                seen_d.add(hd)
                prev_t = ht
                total_s += hs

            if eff_items >= 0 and len(hist) > eff_items:
                raise ValidationError(f"{ectx}.history: exceeds history_max_items")
            if eff_size >= 0 and total_s > eff_size:
                raise ValidationError(f"{ectx}.history: exceeds history_max_size")

        if out_entry_ids != sorted(out_entry_ids) or len(set(out_entry_ids)) != len(out_entry_ids):
            raise ValidationError(f"{ctx}.expected_final.entries: must be sorted unique ids")

        _validate_deleted_list(ef["deleted"], f"{ctx}.expected_final.deleted")
        out_del_ids = [d["id"] for d in ef["deleted"]]
        if out_del_ids != sorted(out_del_ids):
            raise ValidationError(f"{ctx}.expected_final.deleted: must be sorted ascending by id")
        if set(out_entry_ids) & set(out_del_ids):
            raise ValidationError(f"{ctx}.expected_final: id in both entries and deleted")
        if (set(out_entry_ids) | set(out_del_ids)) != all_input_ids:
            raise ValidationError(f"{ctx}.expected_final: IDs do not match input ID union")


def validate_bad_input_case(path: Path, data: dict[str, Any]) -> None:
    _require_exact_keys(
        data, {"id", "description", "rules", "kind", "expected_status", "request"}, path.name
    )
    if data["expected_status"] != "BAD_INPUT":
        raise ValidationError(
            f"{path.name}: expected_status must be 'BAD_INPUT', got {data['expected_status']!r}"
        )
    if not isinstance(data["request"], dict):
        raise ValidationError(f"{path.name}: request must be a JSON object")


def _check_non_empty_str(value: Any, ctx: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{ctx}: must be a non-empty string")
    return value


def _check_valid_wire_line(value: Any, ctx: str) -> dict[str, Any]:
    if not isinstance(value, str) or not value.endswith("\n"):
        raise ValidationError(f"{ctx}: must be a string terminated by '\\n'")
    raw = value.encode("utf-8")
    if len(raw) > SYNC_PROTOCOL_MAX_HEADER_BYTES:
        raise ValidationError(f"{ctx}: exceeds {SYNC_PROTOCOL_MAX_HEADER_BYTES} bytes")
    payload = raw[:-1]
    if not payload or any(b < 0x20 or b == 0x7F for b in payload):
        raise ValidationError(f"{ctx}: payload must be non-empty without ASCII control bytes")

    def no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValidationError(f"{ctx}: duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    def reject_float(token: str) -> Any:
        raise ValidationError(f"{ctx}: floating-point JSON number {token!r} is forbidden")

    def reject_constant(token: str) -> Any:
        raise ValidationError(f"{ctx}: non-standard JSON constant {token!r} is forbidden")

    try:
        parsed = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=no_dup_pairs,
            parse_float=reject_float,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{ctx}: invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError(f"{ctx}: must be a JSON object")
    return parsed


def _check_optional_u64(value: Any, ctx: str) -> int | None:
    if value is None:
        return None
    if not _is_int(value) or value < 0 or value > U64_MAX:
        raise ValidationError(f"{ctx}: must be uint64 or null, got {value!r}")
    return value


def _check_optional_body_bytes(value: Any, ctx: str) -> int | None:
    if value is None:
        return None
    if (
        not _is_int(value)
        or value < SYNC_PROTOCOL_MIN_KDBX_BYTES
        or value > SYNC_PROTOCOL_MAX_VAULT_BYTES
    ):
        raise ValidationError(
            f"{ctx}: must be null or int in [{SYNC_PROTOCOL_MIN_KDBX_BYTES}, {SYNC_PROTOCOL_MAX_VAULT_BYTES}]"
        )
    return value


def _check_invalid_frame_input(vec: dict[str, Any], allowed_errors: frozenset[str], ctx: str) -> None:
    input_keys = [k for k in ("wire_line", "wire_hex", "padded_line") if k in vec]
    if len(input_keys) != 1:
        raise ValidationError(f"{ctx}: must contain exactly one of wire_line, wire_hex, padded_line")
    expected_keys = {"id", "description", "expected_error", input_keys[0]}
    _require_exact_keys(vec, expected_keys, ctx)

    err = vec["expected_error"]
    if not isinstance(err, str) or err not in allowed_errors:
        raise ValidationError(f"{ctx}.expected_error: unrecognized error {err!r}")

    if "wire_line" in vec:
        if not isinstance(vec["wire_line"], str):
            raise ValidationError(f"{ctx}.wire_line: must be string")
    elif "wire_hex" in vec:
        hx = vec["wire_hex"]
        if not isinstance(hx, str) or not EVEN_HEX_RE.match(hx):
            raise ValidationError(f"{ctx}.wire_hex: must be even-length lowercase hex")
    else:
        padded = vec["padded_line"]
        if not isinstance(padded, dict):
            raise ValidationError(f"{ctx}.padded_line: must be an object")
        _require_exact_keys(padded, {"prefix", "suffix", "total_bytes"}, f"{ctx}.padded_line")
        prefix = padded["prefix"]
        suffix = padded["suffix"]
        total = padded["total_bytes"]
        if not isinstance(prefix, str) or not isinstance(suffix, str):
            raise ValidationError(f"{ctx}.padded_line: prefix and suffix must be strings")
        min_len = len(prefix.encode("utf-8")) + len(suffix.encode("utf-8"))
        if not _is_int(total) or total < min_len or total > 65_536:
            raise ValidationError(
                f"{ctx}.padded_line.total_bytes: must be int in [{min_len}, 65536]"
            )


def _derive_server_kind(parsed: dict[str, Any], ctx: str) -> str:
    if "event" in parsed:
        event = parsed["event"]
        if event in ("changed", "heartbeat"):
            return event
        raise ValidationError(f"{ctx}: unexpected server event {event!r}")
    if parsed.get("ok") is False:
        return "error"
    if parsed.get("ok") is True:
        resp_type = parsed.get("type")
        kind_map = {
            "hello": "hello_ok",
            "pong": "pong",
            "stat": "stat_ok",
            "unsubscribe": "unsubscribe_ok",
            "get": "get_ok",
        }
        if resp_type in kind_map:
            return kind_map[resp_type]
    raise ValidationError(f"{ctx}: cannot determine server message kind from wire object")


def validate_sync_protocol_cases() -> tuple[int, int]:
    if not SYNC_PROTOCOL_CASES_DIR.is_dir():
        raise ValidationError(f"missing directory {SYNC_PROTOCOL_CASES_DIR}")

    json_files = sorted(SYNC_PROTOCOL_CASES_DIR.glob("*.json"))
    if not json_files:
        raise ValidationError(f"no JSON files found in {SYNC_PROTOCOL_CASES_DIR}")

    seen_case_ids: set[str] = set()
    total_vectors = 0
    for path in json_files:
        data = _load_strict_json_object(path)
        _require_exact_keys(data, {"id", "description", "protocol", "kind", "vectors"}, path.name)
        cid = data["id"]
        if not isinstance(cid, str) or cid != path.stem:
            raise ValidationError(
                f"{path.name}: case id {cid!r} must match filename stem {path.stem!r}"
            )
        if cid in seen_case_ids:
            raise ValidationError(f"{path.name}: duplicate case id {cid!r}")
        seen_case_ids.add(cid)
        _check_non_empty_str(data["description"], f"{path.name}:description")
        if data["protocol"] != "kpwm-sync-v1":
            raise ValidationError(f"{path.name}: protocol must be 'kpwm-sync-v1'")

        vectors = data["vectors"]
        if not isinstance(vectors, list) or not vectors:
            raise ValidationError(f"{path.name}: vectors must be a non-empty list")

        kind = data["kind"]
        seen_vec_ids: set[str] = set()
        for i, vec in enumerate(vectors):
            ctx = f"{path.name}:vectors[{i}]"
            if not isinstance(vec, dict):
                raise ValidationError(f"{ctx}: must be an object")
            vid = _check_non_empty_str(vec.get("id"), f"{ctx}.id")
            if vid in seen_vec_ids:
                raise ValidationError(f"{ctx}.id: duplicate vector id {vid!r}")
            seen_vec_ids.add(vid)
            _check_non_empty_str(vec.get("description"), f"{ctx}.description")

            if kind == "valid_client_requests":
                _require_exact_keys(
                    vec,
                    {
                        "id",
                        "description",
                        "wire_line",
                        "canonical_line",
                        "expected_op",
                        "expected_id",
                        "expected_body_bytes",
                    },
                    ctx,
                )
                wire_obj = _check_valid_wire_line(vec["wire_line"], f"{ctx}.wire_line")
                canon_obj = _check_valid_wire_line(vec["canonical_line"], f"{ctx}.canonical_line")
                if wire_obj != canon_obj:
                    raise ValidationError(f"{ctx}: wire_line and canonical_line JSON objects differ")
                if vec["expected_op"] not in SYNC_PROTOCOL_OPS:
                    raise ValidationError(f"{ctx}.expected_op: invalid op {vec['expected_op']!r}")
                if not _is_int(vec["expected_id"]) or vec["expected_id"] < 0 or vec["expected_id"] > U64_MAX:
                    raise ValidationError(f"{ctx}.expected_id: must be uint64")
                exp_body = _check_optional_body_bytes(
                    vec["expected_body_bytes"], f"{ctx}.expected_body_bytes"
                )
                if wire_obj.get("op") != vec["expected_op"]:
                    raise ValidationError(f"{ctx}: expected_op does not match wire_line.op")
                if wire_obj.get("id") != vec["expected_id"]:
                    raise ValidationError(f"{ctx}: expected_id does not match wire_line.id")
                if wire_obj.get("body_bytes") != exp_body:
                    raise ValidationError(
                        f"{ctx}: expected_body_bytes does not match wire_line.body_bytes"
                    )
            elif kind == "valid_server_messages":
                _require_exact_keys(
                    vec,
                    {
                        "id",
                        "description",
                        "wire_line",
                        "canonical_line",
                        "expected_kind",
                        "expected_id",
                        "expected_body_bytes",
                    },
                    ctx,
                )
                wire_obj = _check_valid_wire_line(vec["wire_line"], f"{ctx}.wire_line")
                canon_obj = _check_valid_wire_line(vec["canonical_line"], f"{ctx}.canonical_line")
                if wire_obj != canon_obj:
                    raise ValidationError(f"{ctx}: wire_line and canonical_line JSON objects differ")
                if vec["expected_kind"] not in SYNC_PROTOCOL_SERVER_KINDS:
                    raise ValidationError(
                        f"{ctx}.expected_kind: invalid kind {vec['expected_kind']!r}"
                    )
                exp_id = _check_optional_u64(vec["expected_id"], f"{ctx}.expected_id")
                exp_body = _check_optional_body_bytes(
                    vec["expected_body_bytes"], f"{ctx}.expected_body_bytes"
                )
                if _derive_server_kind(wire_obj, f"{ctx}.wire_line") != vec["expected_kind"]:
                    raise ValidationError(f"{ctx}: expected_kind does not match wire_line")
                if wire_obj.get("id") != exp_id:
                    raise ValidationError(f"{ctx}: expected_id does not match wire_line.id")
                if wire_obj.get("body_bytes") != exp_body:
                    raise ValidationError(
                        f"{ctx}: expected_body_bytes does not match wire_line.body_bytes"
                    )
            elif kind in ("invalid_vault_names", "invalid_hashes"):
                _require_exact_keys(vec, {"id", "description", "value"}, ctx)
                if not isinstance(vec["value"], str):
                    raise ValidationError(f"{ctx}.value: must be string")
            elif kind == "invalid_client_frames":
                _check_invalid_frame_input(vec, SYNC_PROTOCOL_CLIENT_ERRORS, ctx)
            elif kind == "invalid_server_frames":
                _check_invalid_frame_input(vec, SYNC_PROTOCOL_SERVER_ERRORS, ctx)
            elif kind == "kdbx_headers":
                _require_exact_keys(vec, {"id", "description", "bytes_hex", "valid"}, ctx)
                hx = vec["bytes_hex"]
                if not isinstance(hx, str) or not EVEN_HEX_RE.match(hx):
                    raise ValidationError(f"{ctx}.bytes_hex: must be even-length lowercase hex")
                if not _is_bool(vec["valid"]):
                    raise ValidationError(f"{ctx}.valid: must be bool")
            else:
                raise ValidationError(f"{path.name}: unknown sync-protocol kind {kind!r}")

        total_vectors += len(vectors)

    return len(json_files), total_vectors


def main() -> int:
    if not CASES_DIR.is_dir():
        print(f"ERROR: {CASES_DIR} does not exist", file=sys.stderr)
        return 1

    json_files = sorted(CASES_DIR.glob("*.json"))
    if not json_files:
        print(f"ERROR: no JSON files found in {CASES_DIR}", file=sys.stderr)
        return 1

    fp_path = CASES_DIR / "fingerprints.json"
    if not fp_path.is_file():
        print(f"ERROR: missing {fp_path}", file=sys.stderr)
        return 1

    try:
        fp_count = validate_fingerprints(fp_path)
        seen_case_ids: set[str] = set()
        two_dev_count = 0
        three_dev_count = 0
        bad_input_count = 0

        for path in json_files:
            if path.name == "fingerprints.json":
                continue
            data = _load_strict_json_object(path)
            cid = data.get("id")
            if not isinstance(cid, str) or cid != path.stem:
                raise ValidationError(
                    f"{path.name}: case id {cid!r} must match filename stem {path.stem!r}"
                )
            if cid in seen_case_ids:
                raise ValidationError(f"{path.name}: duplicate case id {cid!r}")
            seen_case_ids.add(cid)

            desc = data.get("description")
            if not isinstance(desc, str) or not desc.strip():
                raise ValidationError(f"{path.name}: description must be non-empty string")
            if not _is_int(data.get("rules")) or data.get("rules") != 1:
                raise ValidationError(f"{path.name}: rules must be integer 1")

            kind = data.get("kind")
            if kind == "two_device":
                validate_two_device_case(path, data)
                two_dev_count += 1
            elif kind == "three_device":
                validate_three_device_case(path, data)
                three_dev_count += 1
            elif kind == "bad_input":
                validate_bad_input_case(path, data)
                bad_input_count += 1
            else:
                raise ValidationError(f"{path.name}: unknown kind {kind!r}")

        sp_file_count, sp_vector_count = validate_sync_protocol_cases()

    except ValidationError as exc:
        print(f"VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: validated fingerprints.json ({fp_count} vectors), "
        f"{two_dev_count} two_device cases, {three_dev_count} three_device cases, "
        f"{bad_input_count} bad_input cases "
        f"({two_dev_count + three_dev_count + bad_input_count} merge cases total), and "
        f"{sp_file_count} sync-protocol case files ({sp_vector_count} vectors)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
