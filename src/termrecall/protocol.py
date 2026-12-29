# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any, Literal, TypeAlias
from uuid import UUID

from termrecall.adapters.registry import SUPPORTED_ADAPTERS
from termrecall.tabmeta import MAX_PROFILE_CHARS, MAX_TITLE_CHARS, sanitize_profile, sanitize_title
from termrecall.model import (
    CommandDisposition,
    CommandRecord,
    MAX_ARGV_ITEMS,
    OutcomeKind,
    ProcessIdentity,
    CodexBinding,
    OmpBinding,
    PiBinding,
    ResumeChoices,
    RestorationLevel,
    validate_resume_choices,
)
from termrecall.zsh_argv import REVIEWABLE_ARGV_WORD_RE

SCHEMA_VERSION = 1
MAX_MESSAGE_BYTES = 16_384
MAX_RESPONSE_BYTES = 16_384
MAX_LOCAL_FRAME_BYTES = 4_096
MAX_COMMAND_CHARS = 3_072
MAX_PATH_CHARS = 768
MAX_ID_CHARS = 128
MAX_ERROR_MESSAGE_CHARS = 96
MAX_OUTCOME_MESSAGE_CHARS = 160
MAX_DIAGNOSTIC_CHARS = 160
MAX_ITEMS = 256
MAX_JSON_NESTING = 16
# Tool and directory are shared across each page so worst-case UTF-8 rows fit
# within MAX_RESPONSE_BYTES.
RESTORE_OPTIONS_PAGE_SIZE = 12

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_CAPABILITY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_RESUME_TOKEN_RE = re.compile(r"[0-9a-f]{32}")
_NATIVE_SESSION_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
_MAX_INTEGER = 2**63 - 1


class EventType(StrEnum):
    COMMAND_STARTED = "command_started"
    COMMAND_FINISHED = "command_finished"
    PROMPT_READY = "prompt_ready"
    CWD_CHANGED = "cwd_changed"
    EXPLICIT_EXIT = "explicit_exit"
    TAB_META = "tab_meta"


class Operation(StrEnum):
    REGISTER = "register"
    OMP_SESSION = "omp_session"
    PI_SESSION = "pi_session"
    CODEX_SESSION = "codex_session"
    COMMAND_STARTED = "command_started"
    COMMAND_FINISHED = "command_finished"
    PROMPT_READY = "prompt_ready"
    CWD_CHANGED = "cwd_changed"
    EXPLICIT_EXIT = "explicit_exit"
    TAB_META = "tab_meta"
    STATUS = "status"
    SNAPSHOT = "snapshot"
    RESTORE_LIST = "restore_list"
    RESTORE_OPTIONS = "restore_options"
    RESTORE_FALLBACK_PREVIEW = "restore_fallback_preview"
    RESTORE_FALLBACK_EXECUTE = "restore_fallback_execute"
    RESTORE_EXECUTE = "restore_execute"
    RESTORE_RETRY = "restore_retry"
    DISCARD = "discard"


class RestoreFallbackAction(StrEnum):
    RESUME_BOUND = "resume_bound"
    DIRECTORY_ONLY = "directory_only"

FALLBACK_DIRECTORY_WARNING = "recorded directory unavailable; using an alternate directory"
FALLBACK_CHANGED_MESSAGE = "restore fallback preview changed; review a fresh preview"

class ErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    PEER_REJECTED = "peer_rejected"
    UNAUTHORIZED = "unauthorized"
    SEQUENCE_REJECTED = "sequence_rejected"
    WORKSPACE_MISMATCH = "workspace_mismatch"
    UNKNOWN_ITEM = "unknown_item"
    ATTEMPT_MISMATCH = "attempt_mismatch"
    CONFIRM_UNCERTAIN = "confirm_uncertain"
    ADAPTER_UNAVAILABLE = "adapter_unavailable"
    FALLBACK_PREVIEW_UNAVAILABLE = "fallback_preview_unavailable"
    FALLBACK_PREVIEW_CHANGED = "fallback_preview_changed"
    PERSISTENCE_FAILED = "persistence_failed"
    SERVICE_UNAVAILABLE = "service_unavailable"
    INTERNAL_ERROR = "internal_error"


_SAFE_EXTERNAL_TEXT_CATALOG = frozenset({
    FALLBACK_CHANGED_MESSAGE,
    FALLBACK_DIRECTORY_WARNING,
    "healthy",
    "partial",
    "prior_boot",
    "previous_boot",
    "same_boot_dead",
    "process_unknown",
    "explicit_exit",
    "still_alive",
    "restored",
    "tab opened",
    "directory opened",
    "launch status uncertain",
    "terminal launch failed",
    "directory unavailable",
    "terminal executable unavailable",
    "command executable unavailable",
    "could not identify the target window",
    "tab opened in a separate window",
    "selected conversation unavailable",
    "details unavailable",
})
_SAFE_REPLAY_DISPLAY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ./_+-]*$")


@dataclass(frozen=True, slots=True, init=False)
class SafeExternalText:
    value: str

    @classmethod
    def catalog(cls, value: str) -> SafeExternalText:
        if value not in _SAFE_EXTERNAL_TEXT_CATALOG:
            raise ValueError("external text is not in the fixed catalog")
        instance = object.__new__(cls)
        object.__setattr__(instance, "value", value)
        return instance

    @classmethod
    def sanitize(cls, untrusted: object) -> SafeExternalText:
        del untrusted
        return cls.catalog("details unavailable")


@dataclass(frozen=True, slots=True, init=False)
class RedactedDisplay:
    value: str

    @classmethod
    def from_command_record(cls, record: CommandRecord) -> RedactedDisplay:
        if not isinstance(record, CommandRecord):
            raise TypeError("display provenance requires CommandRecord")
        from termrecall.classifier import classify_command

        source = record.executable or record.display
        classified = classify_command(source, record.sequence).record
        if (
            classified.disposition is not CommandDisposition.REPLAYABLE
            or not classified.active
            or classified.executable != record.executable
            or classified.display != record.display
            or not record.active
        ):
            raise ValueError("command record does not match classifier policy")
        value = classified.display
        if len(value) > MAX_DIAGNOSTIC_CHARS or not _SAFE_REPLAY_DISPLAY_RE.fullmatch(value):
            raise ValueError("classified display violates bounded display policy")
        if value.startswith(("cat ", "rm ")) or any(marker in value for marker in ("/etc/", "/private", "..", "=", ";")):
            raise ValueError("classified display violates bounded display policy")
        instance = object.__new__(cls)
        object.__setattr__(instance, "value", value)
        return instance


@dataclass(frozen=True, slots=True, init=False)
class DecodedReplayDisplay:
    value: str

    @classmethod
    def _from_wire(cls, value: str) -> DecodedReplayDisplay:
        instance = object.__new__(cls)
        object.__setattr__(instance, "value", value)
        return instance


ERROR_MESSAGES: Mapping[ErrorCode, str] = {
    ErrorCode.INVALID_REQUEST: "request rejected",
    ErrorCode.PEER_REJECTED: "peer uid rejected",
    ErrorCode.UNAUTHORIZED: "event authority rejected",
    ErrorCode.SEQUENCE_REJECTED: "event sequence rejected",
    ErrorCode.WORKSPACE_MISMATCH: "recovery workspace rejected",
    ErrorCode.UNKNOWN_ITEM: "recovery item rejected",
    ErrorCode.ATTEMPT_MISMATCH: "recovery attempt rejected",
    ErrorCode.CONFIRM_UNCERTAIN: "retry requires confirmation for an uncertain launch",
    ErrorCode.ADAPTER_UNAVAILABLE: "terminal adapter unavailable",
    ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE: "restore fallback preview unavailable",
    ErrorCode.FALLBACK_PREVIEW_CHANGED: FALLBACK_CHANGED_MESSAGE,
    ErrorCode.PERSISTENCE_FAILED: "recovery state was not saved",
    ErrorCode.SERVICE_UNAVAILABLE: "service unavailable",
    ErrorCode.INTERNAL_ERROR: "request could not be completed",
}


@dataclass(frozen=True, slots=True)
class LocalEvent:
    event_type: EventType
    shell_id: str
    cwd: str | None = None
    command_sequence: int | None = None
    command: str | None = None
    exit_status: int | None = None
    title: str | None = None
    profile: str | None = None
    argv: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class RegisterRequest:
    shell_id: str
    identity: ProcessIdentity
    adapter: str
    cwd: str
    sequence: int
    shell_kind: str | None = None


@dataclass(frozen=True, slots=True)
class EventRequest:
    operation: Operation
    shell_id: str
    capability: str
    identity: ProcessIdentity
    sequence: int
    cwd: str | None = None
    command_sequence: int | None = None
    command: str | None = None
    exit_status: int | None = None
    title: str | None = None
    profile: str | None = None
    argv: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class PiSessionRequest:
    shell_id: str
    command_sequence: int
    binding: PiBinding | OmpBinding | None
    tool: str = "pi"


@dataclass(frozen=True, slots=True)
class CodexSessionRequest:
    shell_id: str
    command_sequence: int
    binding: CodexBinding | None


@dataclass(frozen=True, slots=True)
class StatusRequest:
    pass


@dataclass(frozen=True, slots=True)
class SnapshotRequest:
    pass


@dataclass(frozen=True, slots=True)
class RestoreListRequest:
    workspace_id: str | None = None
    attempt_id: str | None = None
    offset: int = 0
    roster_token: str | None = None


@dataclass(frozen=True, slots=True)
class RestoreOptionsRequest:
    workspace_id: str
    item_id: str
    offset: int = 0
    attempt_id: str | None = None


@dataclass(frozen=True, slots=True)
class RestoreFallbackPreviewRequest:
    workspace_id: str
    item_id: str
    target_adapter: str
    action: RestoreFallbackAction
    retry_attempt_id: str | None = None


@dataclass(frozen=True, slots=True)
class RestoreFallbackExecuteRequest:
    reviewed_preview: RestoreFallbackPreviewResponse
    confirm_uncertain: bool = False

    @property
    def workspace_id(self) -> str:
        return self.reviewed_preview.workspace_id

@dataclass(frozen=True, slots=True)
class RestoreExecuteRequest:
    workspace_id: str
    selected_item_ids: Sequence[str]
    approved_item_ids: Sequence[str]
    resume_choices: ResumeChoices = ()


@dataclass(frozen=True, slots=True)
class RestoreRetryRequest:
    workspace_id: str
    attempt_id: str
    approved_item_ids: Sequence[str]
    resume_choices: ResumeChoices = ()
    confirm_uncertain: bool = False


@dataclass(frozen=True, slots=True)
class DiscardRequest:
    workspace_id: str
    confirm: Literal[True]


ServiceRequest: TypeAlias = (
    RegisterRequest | EventRequest | PiSessionRequest | CodexSessionRequest | StatusRequest | SnapshotRequest | RestoreListRequest
    | RestoreOptionsRequest | RestoreFallbackPreviewRequest | RestoreFallbackExecuteRequest
    | RestoreExecuteRequest | RestoreRetryRequest | DiscardRequest
)


@dataclass(frozen=True, slots=True)
class RegisterResponse:
    capability: str
    resume_sequence: int = 0


@dataclass(frozen=True, slots=True)
class EventResponse:
    sequence: int


@dataclass(frozen=True, slots=True)
class StatusResponse:
    ready: Literal[True]
    registered_shells: int
    dirty_generation: int
    durable_generation: int
    write_active: bool
    durability_degraded: bool
    last_error: SafeExternalText | None
    recovery_item_count: int
    diagnostics: Sequence[SafeExternalText]


@dataclass(frozen=True, slots=True)
class SnapshotResponse:
    durable_generation: int


@dataclass(frozen=True, slots=True)
class RecoveryItemView:
    item_id: str
    shell_id: str
    reason: SafeExternalText
    level: RestorationLevel
    directory: str
    directory_warning: SafeExternalText | None
    replay_display: RedactedDisplay | DecodedReplayDisplay | None
    replay_eligible: bool
    resume_command: str = ""
    resume_summary: str = ""
    resume_session_count: int = 0
    bound_session_id: str = ""
    agent_tool: str = ""
    retry_resume_key: str = ""
    launch_uncertain: bool = False
    uncertain_attempt_id: str | None = None
    fallback_retry_attempt_id: str | None = None
    title: str = ""
    profile: str = ""
    # The exact words an approved replay would execute, when the capturing
    # shell recorded them.  Never a key named "argv": responses may not carry
    # raw command payloads.
    replay_argv: tuple[str, ...] = ()

    @property
    def replay_label(self) -> str:
        if not self.replay_eligible:
            return ""
        if self.replay_argv:
            return " ".join(f'"{word}"' if not word or " " in word else word
                            for word in self.replay_argv)
        return self.replay_display.value if self.replay_display is not None else ""


@dataclass(frozen=True, slots=True)
class OutcomeView:
    item_id: str
    kind: OutcomeKind
    message: SafeExternalText


@dataclass(frozen=True, slots=True)
class ProtocolError:
    code: ErrorCode
    message: str


@dataclass(frozen=True, slots=True)
class RestoreListResponse:
    workspace_id: str | None
    items: Sequence[RecoveryItemView]
    diagnostics: Sequence[str]
    next_offset: int | None = None
    roster_token: str | None = None
    captured_at: str = ""


@dataclass(frozen=True, slots=True)
class RestoreOptionView:
    token: str
    session_id: str
    summary: str
    last_activity: str


@dataclass(frozen=True, slots=True)
class RestoreOptionsResponse:
    tool: str
    directory: str
    options: Sequence[RestoreOptionView]
    next_offset: int | None = None


@dataclass(frozen=True, slots=True)
class RestoreFallbackConversation:
    tool: str
    session_id: str

@dataclass(frozen=True, slots=True)
class RestoreFallbackPreviewResponse:
    workspace_id: str
    item_id: str
    recorded_adapter: str
    target_adapter: str
    action: RestoreFallbackAction
    effective_cwd: str
    directory_warning: str | None
    conversation: RestoreFallbackConversation | None
    retry_attempt_id: str | None = None

@dataclass(frozen=True, slots=True)
class RestoreResultSummary:
    success: int
    warning: int
    skip: int
    failure: int
    uncertain: int
    remaining: int


_RESTORE_SUMMARY_KEYS = {kind.value for kind in OutcomeKind} | {"remaining"}


@dataclass(frozen=True, slots=True)
class RestoreResultResponse:
    workspace_id: str
    attempt_id: str
    outcomes: Sequence[OutcomeView]
    remaining_item_ids: Sequence[str]
    summary: RestoreResultSummary | None = None


@dataclass(frozen=True, slots=True)
class DiscardResponse:
    workspace_id: str
    discarded: Literal[True]


@dataclass(frozen=True, slots=True)
class ErrorResponse:
    error: ProtocolError


ServiceResponse: TypeAlias = (
    RegisterResponse | EventResponse | StatusResponse | SnapshotResponse | RestoreListResponse
    | RestoreOptionsResponse | RestoreFallbackPreviewResponse | RestoreResultResponse | DiscardResponse | ErrorResponse
)


class ResponseEncodingError(ValueError):
    pass


def _duplicate_rejector(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _require_json_depth(value: object) -> None:
    stack = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_NESTING:
            raise ValueError("JSON nesting exceeds limit")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)


def _decode_json_line(raw: bytes, limit: int, context: str) -> dict[str, object]:
    if not isinstance(raw, bytes):
        raise ValueError(f"{context} must be bytes")
    if len(raw) > limit:
        raise ValueError(f"{context} message exceeds byte limit")
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError(f"{context} must end in exactly one newline")
    try:
        text = raw[:-1].decode("utf-8")
        value = json.loads(text, object_pairs_hook=_duplicate_rejector)
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"invalid {context} JSON") from exc
    _require_json_depth(value)
    if not isinstance(value, dict):
        raise ValueError(f"{context} must be a JSON object")
    return value


def _encode_json_line(payload: Mapping[str, object], limit: int, context: str) -> bytes:
    try:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError(f"invalid {context} value") from exc
    if len(raw) > limit:
        raise ValueError(f"{context} message exceeds byte limit")
    return raw


def _exact(payload: Mapping[str, object], keys: set[str], context: str) -> None:
    actual = set(payload)
    if actual != keys:
        unknown, missing = actual - keys, keys - actual
        detail = "unknown" if unknown else "missing"
        values = unknown if unknown else missing
        raise ValueError(f"{detail} keys in {context}: {', '.join(sorted(values))}")


def _schema(payload: Mapping[str, object]) -> None:
    value = payload.get("schema_version")
    if type(value) is not int or value != SCHEMA_VERSION:
        raise ValueError("unsupported schema version")


def _string(value: object, name: str, limit: int, *, empty: bool = True) -> str:
    if not isinstance(value, str) or (not empty and not value):
        raise ValueError(f"{name} must be a string")
    if len(value) > limit:
        raise ValueError(f"{name} exceeds character limit")
    if any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise ValueError(f"{name} contains forbidden characters")
    return value


def _id(value: object, name: str = "ID", *, shell: bool = False) -> str:
    result = _string(value, name, MAX_ID_CHARS, empty=False)
    if not _ID_RE.fullmatch(result) or (shell and len(result) < 16):
        raise ValueError(f"invalid {name}")
    return result


def _capability(value: object) -> str:
    result = _string(value, "capability", MAX_ID_CHARS, empty=False)
    if not _CAPABILITY_RE.fullmatch(result):
        raise ValueError("invalid capability")
    return result


def _integer(value: object, name: str, low: int = 0, high: int = _MAX_INTEGER) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"invalid {name}")
    return value


def _boolean(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be boolean")
    return value


def _absolute(value: object, name: str = "path") -> str:
    result = _string(value, name, MAX_PATH_CHARS, empty=False)
    if not PurePosixPath(result).is_absolute():
        raise ValueError(f"{name} must be absolute")
    return result


def _enum(value: object, enum_type: type[StrEnum], name: str) -> Any:
    bounded = _string(value, name, MAX_ID_CHARS, empty=False)
    try:
        return enum_type(bounded)
    except ValueError as exc:
        raise ValueError(f"invalid {name}") from exc


def _identity(value: object) -> ProcessIdentity:
    if not isinstance(value, dict):
        raise ValueError("identity must be an object")
    _exact(value, {"boot_id", "pid", "start_time"}, "identity")
    boot_id = _string(value["boot_id"], "boot_id", MAX_ID_CHARS, empty=False)
    try:
        canonical = str(UUID(boot_id))
    except ValueError as exc:
        raise ValueError("invalid boot_id") from exc
    if canonical != boot_id:
        raise ValueError("boot_id must be canonical UUID text")
    return ProcessIdentity(canonical, _integer(value["pid"], "pid", 1, 2**31 - 1), _integer(value["start_time"], "start_time"))


def _identity_dict(value: ProcessIdentity) -> dict[str, object]:
    return {"boot_id": value.boot_id, "pid": value.pid, "start_time": value.start_time}


def _bounded_typed_sequence(value: object, name: str, *, nonempty: bool = False) -> Sequence[object]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ValueError(f"invalid {name}")
    length = len(value)
    if length > MAX_ITEMS or (nonempty and length == 0):
        raise ValueError(f"invalid {name}")
    return value


def _id_list(value: object, name: str, *, nonempty: bool = False) -> tuple[str, ...]:
    sequence = _bounded_typed_sequence(value, name, nonempty=nonempty)
    result = tuple(_id(item, name) for item in sequence)
    if len(set(result)) != len(result):
        raise ValueError(f"duplicate {name}")
    return result


def _safe_external_text_from_wire(value: object, name: str) -> SafeExternalText:
    text = _string(value, name, MAX_DIAGNOSTIC_CHARS)
    return SafeExternalText.catalog(text)


def _safe_external_text_list(value: object, name: str) -> tuple[SafeExternalText, ...]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ValueError(f"invalid {name}")
    return tuple(_safe_external_text_from_wire(item, name) for item in value)


def _local_decoder(payload: dict[str, object]) -> LocalEvent:
    _schema(payload)
    event_type = _enum(payload.get("type"), EventType, "type")
    base = {"schema_version", "type", "shell_id"}
    extra = {
        EventType.COMMAND_STARTED: {"command_sequence", "command"},
        EventType.COMMAND_FINISHED: {"command_sequence", "exit_status"},
        EventType.PROMPT_READY: {"cwd"}, EventType.CWD_CHANGED: {"cwd"},
        EventType.EXPLICIT_EXIT: set(), EventType.TAB_META: {"title", "profile"},
    }[event_type]
    optional = {"argv"} if event_type is EventType.COMMAND_STARTED else set()
    _exact(payload, base | extra | (set(payload) & optional), "local event")
    return LocalEvent(
        event_type, _id(payload["shell_id"], "shell_id", shell=True),
        _absolute(payload["cwd"], "cwd") if "cwd" in extra else None,
        _integer(payload["command_sequence"], "command_sequence", 1) if "command_sequence" in extra else None,
        _string(payload["command"], "command", MAX_COMMAND_CHARS, empty=False) if "command" in extra else None,
        _integer(payload["exit_status"], "exit_status", 0, 255) if "exit_status" in extra else None,
        _wire_title(payload["title"]) if "title" in extra else None,
        _wire_profile(payload["profile"]) if "profile" in extra else None,
        _argv(payload["argv"]) if "argv" in payload else None,
    )


def _wire_title(value: object) -> str | None:
    # An empty or invalid label carries no metadata.
    return sanitize_title(_string(value, "title", MAX_TITLE_CHARS * 4))


def _wire_profile(value: object) -> str | None:
    return sanitize_profile(_string(value, "profile", MAX_PROFILE_CHARS * 4))


def _argv(value: object) -> tuple[str, ...]:
    """Validate a recorded argv exactly as the capturing shell reported it."""
    if not isinstance(value, list) or not value or len(value) > MAX_ARGV_ITEMS:
        raise ValueError("invalid argv")
    words = tuple(_string(word, "argv word", MAX_COMMAND_CHARS) for word in value)
    if not words[0]:
        raise ValueError("invalid argv")
    return words


def _replay_argv(value: object) -> tuple[str, ...]:
    """Validate the reviewed argv words a restore preview may display."""
    if not isinstance(value, list) or len(value) > MAX_ARGV_ITEMS:
        raise ValueError("invalid replay argv")
    words = tuple(_string(word, "replay argv word", MAX_DIAGNOSTIC_CHARS) for word in value)
    if any(REVIEWABLE_ARGV_WORD_RE.fullmatch(word) is None for word in words):
        raise ValueError("invalid replay argv word")
    if words and not words[0]:
        raise ValueError("invalid replay argv word")
    return words


def decode_local_frame(raw: bytes) -> LocalEvent:
    return _local_decoder(_decode_json_line(raw, MAX_LOCAL_FRAME_BYTES, "local frame"))


def encode_local_frame(event: LocalEvent) -> bytes:
    if not isinstance(event, LocalEvent):
        raise ValueError("unsupported local event")
    payload: dict[str, object] = {"schema_version": 1, "type": event.event_type.value, "shell_id": event.shell_id}
    if event.event_type in (EventType.PROMPT_READY, EventType.CWD_CHANGED): payload["cwd"] = event.cwd
    elif event.event_type is EventType.COMMAND_STARTED:
        payload.update(command_sequence=event.command_sequence, command=event.command)
        if event.argv is not None:
            payload["argv"] = list(event.argv)
    elif event.event_type is EventType.COMMAND_FINISHED: payload.update(command_sequence=event.command_sequence, exit_status=event.exit_status)
    elif event.event_type is EventType.TAB_META: payload.update(title=event.title or "", profile=event.profile or "")
    raw = _encode_json_line(payload, MAX_LOCAL_FRAME_BYTES, "local frame")
    _local_decoder(_decode_json_line(raw, MAX_LOCAL_FRAME_BYTES, "local frame"))
    return raw


def _register(payload: dict[str, object]) -> ServiceRequest:
    _exact(payload, {"schema_version", "operation", "shell_id", "identity", "adapter", "cwd", "sequence"}
           | (payload.keys() & {"shell_kind"}), "register request")
    adapter = _string(payload["adapter"], "adapter", MAX_ID_CHARS, empty=False)
    if adapter not in SUPPORTED_ADAPTERS: raise ValueError("invalid adapter")
    if "shell_kind" in payload and payload["shell_kind"] != "zsh":
        raise ValueError("unsupported captured shell kind")
    return RegisterRequest(_id(payload["shell_id"], "shell_id", shell=True), _identity(payload["identity"]), adapter, _absolute(payload["cwd"], "cwd"), _integer(payload["sequence"], "sequence", 0, 0), payload.get("shell_kind"))


def _pi_session(payload: dict[str, object]) -> ServiceRequest:
    _exact(payload, {"schema_version", "operation", "shell_id", "command_sequence", "binding"}, "agent session")
    tool = "omp" if payload["operation"] == Operation.OMP_SESSION else "pi"
    binding_type = OmpBinding if tool == "omp" else PiBinding
    raw = payload["binding"]
    binding = None
    if raw is not None:
        if not isinstance(raw, dict):
            raise ValueError("invalid Pi binding")
        _exact(raw, {"session_id", "session_file"}, "Pi binding")
        binding = binding_type(_string(raw["session_id"], "session_id", MAX_ID_CHARS), _absolute(raw["session_file"], "session_file"))
    return PiSessionRequest(_id(payload["shell_id"], "shell_id", shell=True),
                            _integer(payload["command_sequence"], "command_sequence", 1), binding, tool)


def _codex_session(payload: dict[str, object]) -> ServiceRequest:
    _exact(payload, {"schema_version", "operation", "shell_id", "command_sequence", "binding"}, "Codex session")
    raw = payload["binding"]
    binding = None
    if raw is not None:
        if not isinstance(raw, dict):
            raise ValueError("invalid Codex binding")
        _exact(raw, {"session_id", "session_file"}, "Codex binding")
        binding = CodexBinding(_string(raw["session_id"], "session_id", MAX_ID_CHARS), _absolute(raw["session_file"], "session_file"))
    return CodexSessionRequest(_id(payload["shell_id"], "shell_id", shell=True),
                               _integer(payload["command_sequence"], "command_sequence", 1), binding)


def _event(payload: dict[str, object], operation: Operation) -> ServiceRequest:
    common = {"schema_version", "operation", "shell_id", "capability", "identity", "sequence"}
    extra = {Operation.COMMAND_STARTED: {"command_sequence", "command"}, Operation.COMMAND_FINISHED: {"command_sequence", "exit_status"}, Operation.PROMPT_READY: {"cwd"}, Operation.CWD_CHANGED: {"cwd"}, Operation.EXPLICIT_EXIT: set(), Operation.TAB_META: {"title", "profile"}}[operation]
    optional = {"argv"} if operation is Operation.COMMAND_STARTED else set()
    _exact(payload, common | extra | (set(payload) & optional), "event request")
    return EventRequest(operation, _id(payload["shell_id"], "shell_id", shell=True), _capability(payload["capability"]), _identity(payload["identity"]), _integer(payload["sequence"], "sequence", 1), _absolute(payload["cwd"], "cwd") if "cwd" in extra else None, _integer(payload["command_sequence"], "command_sequence", 1) if "command_sequence" in extra else None, _string(payload["command"], "command", MAX_COMMAND_CHARS, empty=False) if "command" in extra else None, _integer(payload["exit_status"], "exit_status", 0, 255) if "exit_status" in extra else None, _wire_title(payload["title"]) if "title" in extra else None, _wire_profile(payload["profile"]) if "profile" in extra else None, _argv(payload["argv"]) if "argv" in payload else None)


def _control(payload: dict[str, object], cls: type[StatusRequest] | type[SnapshotRequest] | type[RestoreListRequest]) -> ServiceRequest:
    _exact(payload, {"schema_version", "operation"}, "control request")
    return cls()


def _restore_list(payload: dict[str, object]) -> ServiceRequest:
    base = {"schema_version", "operation"}
    if set(payload) == base:
        return RestoreListRequest()
    attempt = _id(payload.pop("attempt_id"), "attempt_id") if "attempt_id" in payload else None
    paging = "offset" in payload or "roster_token" in payload
    _exact(payload, base | {"workspace_id"} | ({"offset", "roster_token"} if paging else set()), "restore list request")
    if not paging and attempt is None:
        raise ValueError("restore list workspace requires an attempt or page")
    return RestoreListRequest(
        _id(payload["workspace_id"], "workspace_id"),
        attempt,
        _integer(payload["offset"], "offset", 1, MAX_ITEMS - 1) if paging else 0,
        _opaque_token(payload["roster_token"], "roster_token") if paging else None,
    )


def _restore_options(payload: dict[str, object]) -> ServiceRequest:
    offset = _integer(payload.pop("offset", 0), "offset")
    attempt = _id(payload.pop("attempt_id"), "attempt_id") if "attempt_id" in payload else None
    _exact(payload, {"schema_version", "operation", "workspace_id", "item_id"}, "restore options request")
    if attempt is not None and offset:
        raise ValueError("retry option does not support paging")
    return RestoreOptionsRequest(
        _id(payload["workspace_id"], "workspace_id"), _id(payload["item_id"], "item_id"), offset, attempt,
    )


def _restore_fallback_preview(payload: dict[str, object]) -> ServiceRequest:
    retry_id = _id(payload.pop("retry_attempt_id"), "retry_attempt_id") if "retry_attempt_id" in payload else None
    _exact(payload, {"schema_version", "operation", "workspace_id", "item_id", "target_adapter", "action"},
           "restore fallback preview request")
    return RestoreFallbackPreviewRequest(
        _id(payload["workspace_id"], "workspace_id"),
        _id(payload["item_id"], "item_id"),
        _id(payload["target_adapter"], "target_adapter"),
        _enum(payload["action"], RestoreFallbackAction, "action"),
        retry_id,
    )


def _restore_fallback_execute(payload: dict[str, object]) -> ServiceRequest:
    confirmation = _boolean(payload.pop("confirm_uncertain", False), "confirm_uncertain")
    _exact(payload, {"schema_version", "operation", "reviewed_preview"}, "restore fallback execute request")
    preview = payload["reviewed_preview"]
    if not isinstance(preview, dict):
        raise ValueError("reviewed preview must be an object")
    return RestoreFallbackExecuteRequest(_fallback_preview_response(preview, set()), confirmation)

def _execute(payload: dict[str, object]) -> ServiceRequest:
    choices = _pop_resume_choices(payload)
    _exact(payload, {"schema_version", "operation", "workspace_id", "selected_item_ids", "approved_item_ids"}, "restore execute request")
    selected = _id_list(payload["selected_item_ids"], "selected_item_ids", nonempty=True)
    approved = _id_list(payload["approved_item_ids"], "approved_item_ids")
    if not set(approved) <= set(selected): raise ValueError("approved IDs must be selected")
    return RestoreExecuteRequest(
        _id(payload["workspace_id"], "workspace_id"), selected, approved,
        validate_resume_choices(choices, approved),
    )


def _retry(payload: dict[str, object]) -> ServiceRequest:
    choices = _pop_resume_choices(payload)
    confirmation = _boolean(payload.pop("confirm_uncertain", False), "confirm_uncertain")
    _exact(payload, {"schema_version", "operation", "workspace_id", "attempt_id", "approved_item_ids"}, "restore retry request")
    approved = _id_list(payload["approved_item_ids"], "approved_item_ids")
    return RestoreRetryRequest(
        _id(payload["workspace_id"], "workspace_id"), _id(payload["attempt_id"], "attempt_id"),
        approved, validate_resume_choices(choices, approved), confirmation,
    )


def _pop_resume_choices(payload: dict[str, object]) -> dict[str, object]:
    choices = payload.pop("resume_choices", {})
    if not isinstance(choices, dict):
        raise ValueError("resume choices must be an object")
    return choices


def _discard(payload: dict[str, object]) -> ServiceRequest:
    _exact(payload, {"schema_version", "operation", "workspace_id", "confirm"}, "discard request")
    if payload["confirm"] is not True: raise ValueError("confirm must be true")
    return DiscardRequest(_id(payload["workspace_id"], "workspace_id"), True)


REQUEST_DECODERS: dict[Operation, Callable[[dict[str, object]], ServiceRequest]] = {
    Operation.REGISTER: _register,
    Operation.PI_SESSION: _pi_session,
    Operation.OMP_SESSION: _pi_session,
    Operation.CODEX_SESSION: _codex_session,
    Operation.COMMAND_STARTED: lambda p: _event(p, Operation.COMMAND_STARTED),
    Operation.COMMAND_FINISHED: lambda p: _event(p, Operation.COMMAND_FINISHED),
    Operation.PROMPT_READY: lambda p: _event(p, Operation.PROMPT_READY),
    Operation.CWD_CHANGED: lambda p: _event(p, Operation.CWD_CHANGED),
    Operation.EXPLICIT_EXIT: lambda p: _event(p, Operation.EXPLICIT_EXIT),
    Operation.TAB_META: lambda p: _event(p, Operation.TAB_META),
    Operation.STATUS: lambda p: _control(p, StatusRequest),
    Operation.SNAPSHOT: lambda p: _control(p, SnapshotRequest),
    Operation.RESTORE_LIST: _restore_list,
    Operation.RESTORE_OPTIONS: _restore_options,
    Operation.RESTORE_FALLBACK_PREVIEW: _restore_fallback_preview,
    Operation.RESTORE_FALLBACK_EXECUTE: _restore_fallback_execute,
    Operation.RESTORE_EXECUTE: _execute, Operation.RESTORE_RETRY: _retry, Operation.DISCARD: _discard,
}


def decode_request(raw: bytes) -> ServiceRequest:
    payload = _decode_json_line(raw, MAX_MESSAGE_BYTES, "request")
    _schema(payload)
    operation = _enum(payload.get("operation"), Operation, "operation")
    return REQUEST_DECODERS[operation](payload)


def _request_to_dict(request: ServiceRequest) -> dict[str, object]:
    base: dict[str, object] = {"schema_version": 1}
    if isinstance(request, RegisterRequest):
        base.update(operation="register", shell_id=request.shell_id, identity=_identity_dict(request.identity), adapter=request.adapter, cwd=request.cwd, sequence=request.sequence)
        if request.shell_kind is not None:
            base["shell_kind"] = request.shell_kind
    elif isinstance(request, PiSessionRequest):
        binding = request.binding
        base.update(operation=f"{request.tool}_session", shell_id=request.shell_id, command_sequence=request.command_sequence,
                    binding=None if binding is None else {"session_id": binding.session_id, "session_file": binding.session_file})
    elif isinstance(request, CodexSessionRequest):
        binding = request.binding
        base.update(operation="codex_session", shell_id=request.shell_id, command_sequence=request.command_sequence,
                    binding=None if binding is None else {"session_id": binding.session_id, "session_file": binding.session_file})
    elif isinstance(request, EventRequest):
        base.update(operation=request.operation.value, shell_id=request.shell_id, capability=request.capability, identity=_identity_dict(request.identity), sequence=request.sequence)
        if request.operation in (Operation.PROMPT_READY, Operation.CWD_CHANGED): base["cwd"] = request.cwd
        elif request.operation is Operation.COMMAND_STARTED:
            base.update(command_sequence=request.command_sequence, command=request.command)
            if request.argv is not None:
                base["argv"] = list(request.argv)
        elif request.operation is Operation.COMMAND_FINISHED: base.update(command_sequence=request.command_sequence, exit_status=request.exit_status)
        elif request.operation is Operation.TAB_META: base.update(title=request.title or "", profile=request.profile or "")
    elif isinstance(request, StatusRequest): base["operation"] = "status"
    elif isinstance(request, SnapshotRequest): base["operation"] = "snapshot"
    elif isinstance(request, RestoreListRequest):
        base["operation"] = "restore_list"
        if request.workspace_id is not None:
            base["workspace_id"] = request.workspace_id
        if request.attempt_id is not None:
            base["attempt_id"] = request.attempt_id
        if request.offset or request.roster_token is not None:
            base.update(offset=request.offset, roster_token=request.roster_token)
    elif isinstance(request, RestoreOptionsRequest):
        base.update(operation="restore_options", workspace_id=request.workspace_id, item_id=request.item_id)
        if request.offset:
            base["offset"] = request.offset
        if request.attempt_id is not None:
            base["attempt_id"] = request.attempt_id
    elif isinstance(request, RestoreFallbackPreviewRequest):
        base.update(
            operation=Operation.RESTORE_FALLBACK_PREVIEW, workspace_id=request.workspace_id,
            item_id=request.item_id, target_adapter=request.target_adapter, action=request.action,
        )
        if request.retry_attempt_id is not None:
            base["retry_attempt_id"] = request.retry_attempt_id
    elif isinstance(request, RestoreFallbackExecuteRequest):
        base.update(
            operation=Operation.RESTORE_FALLBACK_EXECUTE,
            reviewed_preview=_fallback_preview_dict(request.reviewed_preview),
            confirm_uncertain=request.confirm_uncertain,
        )
    elif isinstance(request, RestoreExecuteRequest): base.update(operation="restore_execute", workspace_id=request.workspace_id, selected_item_ids=list(_id_list(request.selected_item_ids, "selected_item_ids", nonempty=True)), approved_item_ids=list(_id_list(request.approved_item_ids, "approved_item_ids")))
    elif isinstance(request, RestoreRetryRequest): base.update(operation="restore_retry", workspace_id=request.workspace_id, attempt_id=request.attempt_id, approved_item_ids=list(_id_list(request.approved_item_ids, "approved_item_ids")))
    elif isinstance(request, DiscardRequest): base.update(operation="discard", workspace_id=request.workspace_id, confirm=request.confirm)
    else: raise ValueError("unsupported request type")
    return base


def encode_request(request: ServiceRequest) -> bytes:
    payload = _request_to_dict(request)
    if isinstance(request, (RestoreExecuteRequest, RestoreRetryRequest)) and request.resume_choices:
        payload["resume_choices"] = dict(request.resume_choices)
    if isinstance(request, RestoreRetryRequest) and request.confirm_uncertain:
        payload["confirm_uncertain"] = request.confirm_uncertain
    raw = _encode_json_line(payload, MAX_MESSAGE_BYTES, "request")
    decode_request(raw)
    return raw


def _item(value: object) -> RecoveryItemView:
    if not isinstance(value, dict): raise ValueError("item must be object")
    keys = {"item_id", "shell_id", "reason", "level", "directory", "directory_warning", "replay_display", "replay_eligible", "resume_command", "resume_summary", "resume_session_count"}
    keys.update(set(value) & {
        "agent_tool", "bound_session_id", "retry_resume_key", "launch_uncertain", "uncertain_attempt_id",
        "fallback_retry_attempt_id", "title", "profile", "replay_argv",
    })
    _exact(value, keys, "item")
    warning = value["directory_warning"]; display = value["replay_display"]
    return RecoveryItemView(
        _id(value["item_id"], "item_id"),
        _id(value["shell_id"], "shell_id", shell=True),
        _safe_external_text_from_wire(value["reason"], "reason"),
        _enum(value["level"], RestorationLevel, "level"),
        _absolute(value["directory"], "directory"),
        None if warning is None else _safe_external_text_from_wire(warning, "directory_warning"),
        None if display is None else DecodedReplayDisplay._from_wire(
            _string(display, "replay_display", MAX_COMMAND_CHARS)
        ),
        _boolean(value["replay_eligible"], "replay_eligible"),
        _string(value.get("resume_command", ""), "resume_command", MAX_COMMAND_CHARS),
        _string(value.get("resume_summary", ""), "resume_summary", MAX_COMMAND_CHARS),
        _integer(value.get("resume_session_count", 0), "resume_session_count", 0),
        _string(value.get("bound_session_id", ""), "bound_session_id", MAX_ID_CHARS),
        _string(value.get("agent_tool", ""), "agent_tool", MAX_ID_CHARS),
        _string(value.get("retry_resume_key", ""), "retry_resume_key", 32),
        _boolean(value.get("launch_uncertain", False), "launch_uncertain"),
        _id(value["uncertain_attempt_id"], "uncertain_attempt_id") if "uncertain_attempt_id" in value else None,
        _id(value["fallback_retry_attempt_id"], "fallback_retry_attempt_id")
        if "fallback_retry_attempt_id" in value else None,
        _wire_title(value.get("title", "")) or "",
        _wire_profile(value.get("profile", "")) or "",
        _replay_argv(value.get("replay_argv", [])),
    )


def _outcome(value: object) -> OutcomeView:
    if not isinstance(value, dict): raise ValueError("outcome must be object")
    _exact(value, {"item_id", "kind", "message"}, "outcome")
    return OutcomeView(_id(value["item_id"], "item_id"), _enum(value["kind"], OutcomeKind, "kind"), _safe_external_text_from_wire(value["message"], "message"))


def _object_list(value: object, name: str, reader: Callable[[object], Any]) -> tuple[Any, ...]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS: raise ValueError(f"invalid {name}")
    result = tuple(reader(item) for item in value)
    ids = [item.item_id for item in result]
    if len(ids) != len(set(ids)): raise ValueError(f"duplicate {name} IDs")
    return result


def _opaque_token(value: object, name: str) -> str:
    token = _string(value, name, 32, empty=False)
    if not _RESUME_TOKEN_RE.fullmatch(token):
        raise ValueError(f"invalid {name}")
    return token


def _option(value: object) -> RestoreOptionView:
    if not isinstance(value, dict):
        raise ValueError("restore option must be an object")
    _exact(value, {"token", "session_id", "summary", "last_activity"}, "restore option")
    token = _opaque_token(value["token"], "restore option token")
    session_id = _string(value["session_id"], "session_id", MAX_ID_CHARS, empty=False)
    if not _NATIVE_SESSION_ID_RE.fullmatch(session_id):
        raise ValueError("invalid native session ID")
    last_activity = _string(value["last_activity"], "last_activity", 40)
    if not last_activity.isascii():
        raise ValueError("invalid last activity")
    return RestoreOptionView(
        token,
        session_id,
        _string(value["summary"], "summary", MAX_DIAGNOSTIC_CHARS),
        last_activity,
    )


def _fallback_preview_response(p: dict[str, object], common: set[str]) -> RestoreFallbackPreviewResponse:
    optional = p.keys() & {"retry_attempt_id"}
    _exact(p, common | {"workspace_id", "item_id", "recorded_adapter", "target_adapter", "action",
                       "effective_cwd", "directory_warning", "conversation"} | optional, "restore fallback preview response")
    recorded = _id(p["recorded_adapter"], "recorded_adapter")
    target = _id(p["target_adapter"], "target_adapter")
    if recorded not in SUPPORTED_ADAPTERS or target not in SUPPORTED_ADAPTERS or target == recorded:
        raise ValueError("invalid fallback preview adapters")
    action = _enum(p["action"], RestoreFallbackAction, "action")
    warning = p["directory_warning"]
    if warning is not None and warning != FALLBACK_DIRECTORY_WARNING:
        raise ValueError("invalid fallback directory warning")
    value = p["conversation"]
    conversation = None
    if action is RestoreFallbackAction.RESUME_BOUND:
        if warning is not None or not isinstance(value, dict):
            raise ValueError("bound preview requires a conversation and no directory warning")
        _exact(value, {"tool", "session_id"}, "fallback preview conversation")
        tool = _id(value["tool"], "tool")
        session_id = _string(value["session_id"], "session_id", MAX_ID_CHARS, empty=False)
        if tool not in {"pi", "codex", "omp"} or not _NATIVE_SESSION_ID_RE.fullmatch(session_id):
            raise ValueError("invalid fallback preview conversation")
        conversation = RestoreFallbackConversation(tool, session_id)
    elif value is not None:
        raise ValueError("directory preview cannot contain a conversation")
    return RestoreFallbackPreviewResponse(
        _id(p["workspace_id"], "workspace_id"), _id(p["item_id"], "item_id"), recorded, target, action,
        _absolute(p["effective_cwd"], "effective_cwd"), warning, conversation,
        _id(p["retry_attempt_id"], "retry_attempt_id") if optional else None,
    )


def _fallback_preview_dict(preview: RestoreFallbackPreviewResponse) -> dict[str, object]:
    if not isinstance(preview, RestoreFallbackPreviewResponse):
        raise ValueError("invalid reviewed preview")
    conversation = preview.conversation
    if conversation is not None and not isinstance(conversation, RestoreFallbackConversation):
        raise ValueError("invalid fallback preview conversation")
    payload = {
        "workspace_id": preview.workspace_id, "item_id": preview.item_id,
        "recorded_adapter": preview.recorded_adapter, "target_adapter": preview.target_adapter,
        "action": preview.action, "effective_cwd": preview.effective_cwd,
        "directory_warning": preview.directory_warning,
        "conversation": None if conversation is None else {"tool": conversation.tool, "session_id": conversation.session_id},
    }
    if preview.retry_attempt_id is not None:
        payload["retry_attempt_id"] = preview.retry_attempt_id
    return payload

def _decode_response_payload(p: dict[str, object]) -> ServiceResponse:
    _schema(p); ok = _boolean(p.get("ok"), "ok"); response = _string(p.get("response"), "response", MAX_ID_CHARS, empty=False)
    common = {"schema_version", "ok", "response"}
    if response == "register" and ok: _exact(p, common | {"capability", "resume_sequence"}, response); return RegisterResponse(_capability(p["capability"]), _integer(p["resume_sequence"], "resume_sequence", 0))
    if response == "event" and ok: _exact(p, common | {"sequence"}, response); return EventResponse(_integer(p["sequence"], "sequence", 1))
    if response == "status" and ok:
        keys = {"ready", "registered_shells", "dirty_generation", "durable_generation", "write_active", "durability_degraded", "last_error", "recovery_item_count", "diagnostics"}; _exact(p, common | keys, response)
        if p["ready"] is not True: raise ValueError("ready must be true")
        error = p["last_error"]
        return StatusResponse(True, _integer(p["registered_shells"], "registered_shells"), _integer(p["dirty_generation"], "dirty_generation"), _integer(p["durable_generation"], "durable_generation"), _boolean(p["write_active"], "write_active"), _boolean(p["durability_degraded"], "durability_degraded"), None if error is None else _safe_external_text_from_wire(error, "last_error"), _integer(p["recovery_item_count"], "recovery_item_count"), _safe_external_text_list(p["diagnostics"], "diagnostics"))
    if response == "snapshot" and ok: _exact(p, common | {"durable_generation"}, response); return SnapshotResponse(_integer(p["durable_generation"], "durable_generation"))
    if response == "restore_list" and ok:
        optional = {"next_offset", "roster_token", "captured_at"}
        _exact(p, common | {"workspace_id", "items", "diagnostics"} | (p.keys() & optional), response)
        items = _object_list(p["items"], "items", _item)
        workspace = p["workspace_id"]
        if (workspace is None) != (not items): raise ValueError("workspace_id must be null iff items empty")
        if ("next_offset" in p and "roster_token" not in p) or (workspace is None and p.keys() & optional):
            raise ValueError("invalid restore list pagination")
        return RestoreListResponse(
            None if workspace is None else _id(workspace, "workspace_id"), items,
            _safe_external_text_list(p["diagnostics"], "diagnostics"),
            _integer(p["next_offset"], "next_offset", 1, MAX_ITEMS - 1) if "next_offset" in p else None,
            _opaque_token(p["roster_token"], "roster_token") if "roster_token" in p else None,
            _string(p.get("captured_at", ""), "captured_at", 40),
        )
    if response == "restore_options" and ok:
        _exact(p, common | {"tool", "directory", "options", "next_offset"}, response)
        values = p["options"]
        if not isinstance(values, list) or len(values) > RESTORE_OPTIONS_PAGE_SIZE:
            raise ValueError("invalid restore options page")
        options = tuple(_option(value) for value in values)
        if len({option.token for option in options}) != len(options):
            raise ValueError("duplicate restore option tokens")
        next_offset = p["next_offset"]
        return RestoreOptionsResponse(
            _id(p["tool"], "tool"), _absolute(p["directory"], "directory"), options,
            None if next_offset is None else _integer(next_offset, "next_offset", 1),
        )
    if response == Operation.RESTORE_FALLBACK_PREVIEW and ok:
        return _fallback_preview_response(p, common)
    if response == "restore_result" and ok:
        _exact(p, common | {"workspace_id", "attempt_id", "outcomes", "remaining_item_ids"} | (p.keys() & {"summary"}), response)
        outcomes = _object_list(p["outcomes"], "outcomes", _outcome)
        remaining = _id_list(p["remaining_item_ids"], "remaining_item_ids")
        summary = None
        if "summary" in p:
            value = p["summary"]
            if not isinstance(value, dict) or outcomes or remaining:
                raise ValueError("invalid restore summary")
            _exact(value, _RESTORE_SUMMARY_KEYS, "restore summary")
            counts = {key: _integer(count, key, 0, MAX_ITEMS) for key, count in value.items()}
            if sum(count for key, count in counts.items() if key != "remaining") > MAX_ITEMS:
                raise ValueError("restore summary exceeds item limit")
            summary = RestoreResultSummary(**counts)
        return RestoreResultResponse(
            _id(p["workspace_id"], "workspace_id"), _id(p["attempt_id"], "attempt_id"), outcomes, remaining, summary,
        )
    if response == "discard" and ok:
        _exact(p, common | {"workspace_id", "discarded"}, response)
        if p["discarded"] is not True: raise ValueError("discarded must be true")
        return DiscardResponse(_id(p["workspace_id"], "workspace_id"), True)
    if response == "error" and not ok:
        _exact(p, common | {"error"}, response); value = p["error"]
        if not isinstance(value, dict): raise ValueError("error must be object")
        _exact(value, {"code", "message"}, "error"); code = _enum(value["code"], ErrorCode, "error code"); message = _string(value["message"], "error message", MAX_ERROR_MESSAGE_CHARS)
        if message != ERROR_MESSAGES[code]: raise ValueError("invalid fixed error message")
        return ErrorResponse(ProtocolError(code, message))
    raise ValueError("invalid response discriminator")


def decode_response(raw: bytes) -> ServiceResponse:
    return _decode_response_payload(_decode_json_line(raw, MAX_RESPONSE_BYTES, "response"))


def _typed_values(value: object, name: str, expected: type) -> tuple[object, ...]:
    sequence = _bounded_typed_sequence(value, name)
    values = tuple(sequence)
    if any(not isinstance(item, expected) for item in values):
        raise ValueError(f"invalid {name} element")
    return values


def _typed_safe_text_values(value: object, name: str) -> tuple[str, ...]:
    return tuple(item.value for item in _typed_values(value, name, SafeExternalText))


def _item_dict(item: RecoveryItemView) -> dict[str, object]:
    if not isinstance(item.reason, SafeExternalText):
        raise ValueError("reason lacks safe external provenance")
    if item.directory_warning is not None and not isinstance(item.directory_warning, SafeExternalText):
        raise ValueError("directory_warning lacks safe external provenance")
    if item.replay_display is not None and not isinstance(item.replay_display, RedactedDisplay):
        raise ValueError("replay_display lacks classifier provenance")
    payload = {"item_id": item.item_id, "shell_id": item.shell_id, "reason": item.reason.value, "level": item.level.value, "directory": item.directory, "directory_warning": None if item.directory_warning is None else item.directory_warning.value, "replay_display": None if item.replay_display is None else item.replay_display.value, "replay_eligible": item.replay_eligible, "resume_command": item.resume_command, "resume_summary": item.resume_summary, "resume_session_count": item.resume_session_count, **({"bound_session_id": item.bound_session_id} if item.bound_session_id else {}), **({"agent_tool": item.agent_tool} if item.agent_tool else {}), **({"retry_resume_key": item.retry_resume_key} if item.retry_resume_key else {}), **({"launch_uncertain": True} if item.launch_uncertain else {}), **({"uncertain_attempt_id": item.uncertain_attempt_id} if item.uncertain_attempt_id is not None else {}), **({"replay_argv": list(item.replay_argv)} if item.replay_argv else {})}
    if item.title:
        payload["title"] = item.title
    if item.profile:
        payload["profile"] = item.profile
    if item.fallback_retry_attempt_id is not None:
        payload["fallback_retry_attempt_id"] = item.fallback_retry_attempt_id
    return payload


def _outcome_dict(item: OutcomeView) -> dict[str, object]:
    if not isinstance(item.message, SafeExternalText):
        raise ValueError("outcome message lacks safe external provenance")
    return {"item_id": item.item_id, "kind": item.kind.value, "message": item.message.value}


def _response_to_dict(response: ServiceResponse) -> dict[str, object]:
    p: dict[str, object] = {"schema_version": 1, "ok": True}
    if isinstance(response, RegisterResponse): p.update(response="register", capability=response.capability, resume_sequence=response.resume_sequence)
    elif isinstance(response, EventResponse): p.update(response="event", sequence=response.sequence)
    elif isinstance(response, StatusResponse):
        if response.last_error is not None and not isinstance(response.last_error, SafeExternalText): raise ValueError("last_error lacks safe external provenance")
        p.update(response="status", ready=response.ready, registered_shells=response.registered_shells, dirty_generation=response.dirty_generation, durable_generation=response.durable_generation, write_active=response.write_active, durability_degraded=response.durability_degraded, last_error=None if response.last_error is None else response.last_error.value, recovery_item_count=response.recovery_item_count, diagnostics=list(_typed_safe_text_values(response.diagnostics, "diagnostics")))
    elif isinstance(response, SnapshotResponse): p.update(response="snapshot", durable_generation=response.durable_generation)
    elif isinstance(response, RestoreListResponse):
        p.update(
            response="restore_list", workspace_id=response.workspace_id,
            items=[_item_dict(i) for i in _typed_values(response.items, "items", RecoveryItemView)],
            diagnostics=list(_typed_safe_text_values(response.diagnostics, "diagnostics")),
        )
        if response.next_offset is not None:
            p["next_offset"] = response.next_offset
        if response.roster_token is not None:
            p["roster_token"] = response.roster_token
        if response.captured_at:
            p["captured_at"] = response.captured_at
    elif isinstance(response, RestoreOptionsResponse):
        p.update(
            response="restore_options", tool=response.tool, directory=response.directory,
            options=[
                {"token": item.token, "session_id": item.session_id, "summary": item.summary,
                 "last_activity": item.last_activity}
                for item in _typed_values(response.options, "options", RestoreOptionView)
            ],
            next_offset=response.next_offset,
        )
    elif isinstance(response, RestoreFallbackPreviewResponse):
        p.update(response=Operation.RESTORE_FALLBACK_PREVIEW, **_fallback_preview_dict(response))
    elif isinstance(response, RestoreResultResponse):
        p.update(
            response="restore_result", workspace_id=response.workspace_id, attempt_id=response.attempt_id,
            outcomes=[_outcome_dict(i) for i in _typed_values(response.outcomes, "outcomes", OutcomeView)],
            remaining_item_ids=list(_id_list(response.remaining_item_ids, "remaining_item_ids")),
        )
        if response.summary is not None:
            if not isinstance(response.summary, RestoreResultSummary):
                raise ValueError("invalid restore summary")
            p["summary"] = {name: getattr(response.summary, name) for name in _RESTORE_SUMMARY_KEYS}
    elif isinstance(response, DiscardResponse): p.update(response="discard", workspace_id=response.workspace_id, discarded=response.discarded)
    elif isinstance(response, ErrorResponse): p.update(ok=False, response="error", error={"code": response.error.code.value, "message": response.error.message})
    else: raise ResponseEncodingError("unsupported response type")
    return p


def _safe_response_tree(value: object, *, register: bool = False) -> None:
    if isinstance(value, BaseException): raise ResponseEncodingError("exception objects forbidden")
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"command", "approved_command", "argv", "executable"} or (key == "capability" and not register): raise ResponseEncodingError("sensitive response key forbidden")
            _safe_response_tree(child, register=register)
    elif isinstance(value, (list, tuple)):
        for child in value: _safe_response_tree(child, register=register)


def encode_response(response: ServiceResponse) -> bytes:
    try:
        payload = _response_to_dict(response); _safe_response_tree(payload, register=isinstance(response, RegisterResponse))
        raw = _encode_json_line(payload, MAX_RESPONSE_BYTES, "response"); decode_response(raw); return raw
    except ResponseEncodingError: raise
    except (ValueError, TypeError, AttributeError) as exc: raise ResponseEncodingError("response encoding failed") from exc


INTERNAL_ERROR = ErrorResponse(ProtocolError(ErrorCode.INTERNAL_ERROR, ERROR_MESSAGES[ErrorCode.INTERNAL_ERROR]))
FALLBACK_ERROR_BYTES = encode_response(INTERNAL_ERROR)
assert len(FALLBACK_ERROR_BYTES) <= MAX_RESPONSE_BYTES
