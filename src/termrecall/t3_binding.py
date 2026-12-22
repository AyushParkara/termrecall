# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a durably observed T3-managed agent process to a provider-verified thread.

Evidence rule
-------------
A binding is written only when every step below is satisfied by provider
evidence read from the observed process itself or from T3 Code's own state:

1. the observation belongs to the current boot;
2. the observed process still exists with the same PID *and* start time;
3. that process's own environment carries ``T3CODE_THREAD_ID``;
4. that thread id, with T3's recorded environment id, forms an exact
   :class:`~termrecall.t3_reference.T3ThreadReference`;
5. T3's own state records the thread and does not mark it ended.

Process name, working directory, ancestry and recency are discovery hints
only. They never authorize a binding, never merge instances, and never pick a
thread. Every other outcome refuses with a recorded reason.

Binding is data only: nothing here opens a browser or launches anything.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from urllib.parse import quote
from uuid import UUID

from termrecall.agent_inventory import valid_agent_process_name
from termrecall.agent_snapshot import AgentSnapshot
from termrecall.lifecycle_fs import (
    _open_dir_chain, _validate_parent_fd, atomic_write, ensure_parent_directory,
)
from termrecall.processes import (
    ProcessFilesystemError, ProcessInspectionError, read_process_start_time,
)
from termrecall.t3_reference import T3ThreadReference

_MAX_BYTES = 262_144
_MAX_BINDINGS = 256
_MAX_REFUSALS = 256
_MAX_ENVIRON_BYTES = 4 * 1024 * 1024
_MAX_ENVIRONMENT_ID_BYTES = 256
_MAX_DETAIL_CHARS = 200
_THREAD_ID_VARIABLE = b"T3CODE_THREAD_ID="
_BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9._~-]{1,256}", re.ASCII)


class RefusalReason(StrEnum):
    """Why an observed instance was not bound to a thread."""

    OBSERVATION_NOT_CURRENT_BOOT = "observation-not-current-boot"
    UNSUPPORTED_PLATFORM = "unsupported-platform"
    PROCESS_GONE = "process-gone"
    PROCESS_IDENTITY_CHANGED = "process-identity-changed"
    PROCESS_EVIDENCE_UNREADABLE = "process-evidence-unreadable"
    NO_AUTHORITATIVE_THREAD_LINK = "no-authoritative-thread-link"
    AMBIGUOUS_THREAD_LINK = "ambiguous-thread-link"
    MALFORMED_THREAD_ID = "malformed-thread-id"
    STATE_UNREADABLE = "state-unreadable"
    ENVIRONMENT_ID_UNAVAILABLE = "environment-id-unavailable"
    THREAD_NOT_IN_PROVIDER_STATE = "thread-not-in-provider-state"
    THREAD_ENDED = "thread-ended"
    INSTANCE_ALREADY_BOUND = "instance-already-bound"
    THREAD_BOUND_TO_LIVE_INSTANCE = "thread-bound-to-live-instance"


# Refusals that contradict a stored binding: provider state, not a read failure.
_NEGATIVE_THREAD_REASONS = frozenset({
    RefusalReason.THREAD_ENDED,
    RefusalReason.THREAD_NOT_IN_PROVIDER_STATE,
})


class ThreadState(StrEnum):
    """What T3's own state records about a thread."""

    ACTIVE = "active"
    ENDED = "ended"
    UNKNOWN = "unknown"


def _detail(text: object) -> str:
    value = str(text).replace("\n", " ").strip()
    return value[:_MAX_DETAIL_CHARS] if value.isprintable() else "unprintable diagnostic"


@dataclass(frozen=True, slots=True)
class InstanceKey:
    """Identity of one observed process instance across a restart."""

    boot_id: str
    pid: int
    start_time: int

    def __post_init__(self) -> None:
        if not isinstance(self.boot_id, str) or _BOOT_ID.fullmatch(self.boot_id) is None:
            raise ValueError("instance boot id must be a canonical UUID")
        if type(self.pid) is not int or not 0 < self.pid < 2**31:
            raise ValueError("instance pid must be a positive 31-bit integer")
        if type(self.start_time) is not int or not 0 <= self.start_time < 2**64:
            raise ValueError("instance start time must be a non-negative integer")


@dataclass(frozen=True, slots=True)
class T3Binding:
    """One verified reference held by exactly one observed instance."""

    instance: InstanceKey
    tool: str
    reference: T3ThreadReference
    bound_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.instance, InstanceKey):
            raise ValueError("binding requires an instance key")
        if not valid_agent_process_name(self.tool):
            raise ValueError("binding tool must be a valid agent process name")
        if not isinstance(self.reference, T3ThreadReference):
            raise ValueError("binding requires an exact T3 thread reference")
        if self.bound_at.utcoffset() is None:
            raise ValueError("binding timestamp must be timezone aware")


@dataclass(frozen=True, slots=True)
class T3Refusal:
    """One recorded reason an observed instance was left unbound."""

    instance: InstanceKey
    tool: str
    reason: RefusalReason
    detail: str
    recorded_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.instance, InstanceKey):
            raise ValueError("refusal requires an instance key")
        if not valid_agent_process_name(self.tool):
            raise ValueError("refusal tool must be a valid agent process name")
        if not isinstance(self.reason, RefusalReason):
            raise ValueError("refusal requires a known reason")
        if not isinstance(self.detail, str) or not self.detail or not self.detail.isprintable():
            raise ValueError("refusal detail must be non-empty printable text")
        if len(self.detail) > _MAX_DETAIL_CHARS:
            raise ValueError("refusal detail exceeds its length limit")
        if self.recorded_at.utcoffset() is None:
            raise ValueError("refusal timestamp must be timezone aware")


@dataclass(frozen=True, slots=True)
class ProcessEvidence:
    """What one live process says about itself."""

    start_time: int
    thread_id: str | None


class EvidenceUnavailable(Exception):
    """The process could not be asked for evidence."""

    def __init__(self, reason: RefusalReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = _detail(detail)


class StateUnavailable(Exception):
    """T3's own state could not answer."""

    def __init__(self, reason: RefusalReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = _detail(detail)


EvidenceReader = Callable[[int], ProcessEvidence]


class T3StateReader:
    """Seam over T3 Code's own local state."""

    def environment_id(self) -> str:
        raise NotImplementedError

    def thread_state(self, thread_id: str) -> ThreadState:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Live process evidence
# ---------------------------------------------------------------------------


def _read_environ(pid: int, proc_root: Path) -> bytes:
    try:
        root_fd = os.open(proc_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise EvidenceUnavailable(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"cannot open process filesystem: {exc.strerror}"
        ) from exc
    try:
        try:
            pid_fd = os.open(str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        except FileNotFoundError as exc:
            raise EvidenceUnavailable(RefusalReason.PROCESS_GONE, f"no process directory for pid {pid}") from exc
        except OSError as exc:
            raise EvidenceUnavailable(
                RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"cannot open process {pid}: {exc.strerror}"
            ) from exc
        try:
            try:
                fd = os.open("environ", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pid_fd)
            except FileNotFoundError as exc:
                raise EvidenceUnavailable(
                    RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"process {pid} exposes no environment"
                ) from exc
            except OSError as exc:
                raise EvidenceUnavailable(
                    RefusalReason.PROCESS_EVIDENCE_UNREADABLE,
                    f"cannot read environment of process {pid}: {exc.strerror}",
                ) from exc
            try:
                raw = os.read(fd, _MAX_ENVIRON_BYTES + 1)
            except OSError as exc:
                raise EvidenceUnavailable(
                    RefusalReason.PROCESS_EVIDENCE_UNREADABLE,
                    f"cannot read environment of process {pid}: {exc.strerror}",
                ) from exc
            finally:
                os.close(fd)
        finally:
            os.close(pid_fd)
    finally:
        os.close(root_fd)
    if len(raw) > _MAX_ENVIRON_BYTES:
        raise EvidenceUnavailable(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE,
            f"environment of process {pid} exceeds the {_MAX_ENVIRON_BYTES} byte read limit",
        )
    return raw


def _thread_id_from_environ(raw: bytes, pid: int) -> str | None:
    """Return the single T3CODE_THREAD_ID the process carries, if any."""
    values = set()
    for entry in raw.split(b"\0"):
        if not entry.startswith(_THREAD_ID_VARIABLE):
            continue
        try:
            values.add(entry[len(_THREAD_ID_VARIABLE):].decode("ascii"))
        except UnicodeDecodeError as exc:
            raise EvidenceUnavailable(
                RefusalReason.MALFORMED_THREAD_ID, f"process {pid} carries a non-ASCII thread id"
            ) from exc
    if not values:
        return None
    if len(values) > 1:
        raise EvidenceUnavailable(
            RefusalReason.AMBIGUOUS_THREAD_LINK,
            f"process {pid} carries {len(values)} conflicting thread ids",
        )
    return values.pop()


def linux_process_evidence(pid: int, proc_root: Path = Path("/proc")) -> ProcessEvidence:
    """Read start time and T3CODE_THREAD_ID from one live Linux process."""
    try:
        start_time = read_process_start_time(pid, proc_root)
    except FileNotFoundError as exc:
        raise EvidenceUnavailable(RefusalReason.PROCESS_GONE, f"no process directory for pid {pid}") from exc
    except ProcessFilesystemError as exc:
        raise EvidenceUnavailable(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"cannot open process filesystem: {exc}"
        ) from exc
    except ProcessInspectionError as exc:
        raise EvidenceUnavailable(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"cannot inspect process {pid}: {exc}"
        ) from exc
    except OSError as exc:
        raise EvidenceUnavailable(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE, f"cannot inspect process {pid}: {exc.strerror}"
        ) from exc
    return ProcessEvidence(start_time, _thread_id_from_environ(_read_environ(pid, proc_root), pid))


def default_evidence_reader() -> EvidenceReader:
    """The real reader for this platform, or one that always refuses."""
    if sys.platform != "linux":
        def unsupported(pid: int) -> ProcessEvidence:
            raise EvidenceUnavailable(
                RefusalReason.UNSUPPORTED_PLATFORM,
                f"process environment evidence is unavailable on {sys.platform}",
            )

        return unsupported
    return linux_process_evidence


# ---------------------------------------------------------------------------
# T3 Code local state
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SqliteT3State(T3StateReader):
    """Read-only view of one T3 Code state directory."""

    state_dir: Path

    def environment_id(self) -> str:
        path = self.state_dir / "environment-id"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError as exc:
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"{path} is absent"
            ) from exc
        except OSError as exc:
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"cannot read {path}: {exc.strerror}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise StateUnavailable(
                    RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"{path} is not a regular file"
                )
            raw = os.read(fd, _MAX_ENVIRONMENT_ID_BYTES + 1)
        except OSError as exc:
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"cannot read {path}: {exc.strerror}"
            ) from exc
        finally:
            os.close(fd)
        if len(raw) > _MAX_ENVIRONMENT_ID_BYTES:
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"{path} exceeds its size limit"
            )
        try:
            value = raw.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"{path} is not ASCII"
            ) from exc
        if _IDENTIFIER.fullmatch(value) is None or value in (".", ".."):
            raise StateUnavailable(
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, f"{path} does not hold a usable environment id"
            )
        return value

    def thread_state(self, thread_id: str) -> ThreadState:
        database = self.state_dir / "statev2.sqlite"
        if not database.is_file():
            raise StateUnavailable(RefusalReason.STATE_UNREADABLE, f"{database} is absent")
        uri = f"file:{quote(str(database))}?mode=ro"
        try:
            connection = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.Error as exc:
            raise StateUnavailable(RefusalReason.STATE_UNREADABLE, f"cannot open {database}: {exc}") from exc
        try:
            try:
                row = connection.execute(
                    "SELECT archived_at, deleted_at FROM orchestration_v2_projection_threads WHERE thread_id = ?",
                    (thread_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise StateUnavailable(
                    RefusalReason.STATE_UNREADABLE, f"cannot read thread state from {database}: {exc}"
                ) from exc
        finally:
            connection.close()
        if row is None:
            return ThreadState.UNKNOWN
        archived_at, deleted_at = row
        return ThreadState.ENDED if archived_at is not None or deleted_at is not None else ThreadState.ACTIVE


def default_state_dir() -> Path:
    return Path.home() / ".t3" / "userdata"


def default_state_reader() -> T3StateReader:
    return SqliteT3State(default_state_dir())


# ---------------------------------------------------------------------------
# The evidence rule
# ---------------------------------------------------------------------------


def _instance_is_live(
    key: InstanceKey, current_boot_id: str, evidence_reader: EvidenceReader,
) -> bool:
    if key.boot_id != current_boot_id:
        return False
    try:
        evidence = evidence_reader(key.pid)
    except EvidenceUnavailable:
        return False
    return evidence.start_time == key.start_time


def evaluate_instance(
    instance: InstanceKey,
    tool: str,
    *,
    current_boot_id: str,
    evidence_reader: EvidenceReader,
    state_reader: T3StateReader,
    existing: Sequence[T3Binding] = (),
    now: datetime | None = None,
) -> T3Binding | T3Refusal:
    """Apply the evidence rule to one observed instance.

    Returns a binding only when provider evidence links this exact process
    instance to an exact, live thread. Every other outcome is a refusal.
    """
    moment = datetime.now(timezone.utc) if now is None else now

    def refuse(reason: RefusalReason, detail: str) -> T3Refusal:
        return T3Refusal(instance, tool, reason, _detail(detail), moment)

    if instance.boot_id != current_boot_id:
        return refuse(
            RefusalReason.OBSERVATION_NOT_CURRENT_BOOT,
            "observation predates the current boot; its process cannot be verified",
        )

    try:
        evidence = evidence_reader(instance.pid)
    except EvidenceUnavailable as exc:
        return refuse(exc.reason, exc.detail)

    if evidence.start_time != instance.start_time:
        return refuse(
            RefusalReason.PROCESS_IDENTITY_CHANGED,
            f"pid {instance.pid} now belongs to a different process instance",
        )
    if evidence.thread_id is None:
        return refuse(
            RefusalReason.NO_AUTHORITATIVE_THREAD_LINK,
            f"process {instance.pid} carries no {_THREAD_ID_VARIABLE.decode()} in its environment",
        )

    try:
        environment_id = state_reader.environment_id()
    except StateUnavailable as exc:
        return refuse(exc.reason, exc.detail)

    try:
        reference = T3ThreadReference(environment_id, evidence.thread_id)
    except ValueError:
        return refuse(
            RefusalReason.MALFORMED_THREAD_ID,
            "the recorded thread or environment id is not a usable thread reference",
        )

    try:
        state = state_reader.thread_state(reference.thread_id)
    except StateUnavailable as exc:
        return refuse(exc.reason, exc.detail)
    if state is ThreadState.UNKNOWN:
        return refuse(
            RefusalReason.THREAD_NOT_IN_PROVIDER_STATE,
            "T3 state does not record this thread",
        )
    if state is ThreadState.ENDED:
        return refuse(RefusalReason.THREAD_ENDED, "T3 state marks this thread as ended")

    held = [binding for binding in existing if binding.instance == instance]
    if held:
        if held[0].reference == reference:
            return held[0]  # Already bound to this exact reference; keep it unchanged.
        return refuse(
            RefusalReason.INSTANCE_ALREADY_BOUND,
            "this observation already holds a different bound reference",
        )

    for binding in existing:
        if binding.reference != reference:
            continue
        if _instance_is_live(binding.instance, current_boot_id, evidence_reader):
            return refuse(
                RefusalReason.THREAD_BOUND_TO_LIVE_INSTANCE,
                f"this thread is already bound to live pid {binding.instance.pid}",
            )

    return T3Binding(instance, tool, reference, moment)


# ---------------------------------------------------------------------------
# Private per-user state
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BindingState:
    bindings: tuple[T3Binding, ...] = ()
    refusals: tuple[T3Refusal, ...] = ()


@dataclass(frozen=True, slots=True)
class BindResult:
    decisions: tuple[T3Binding | T3Refusal, ...]
    bindings: tuple[T3Binding, ...]
    refusals: tuple[T3Refusal, ...]
    pruned: tuple[T3Binding, ...] = ()


def binding_path() -> Path:
    root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return root / "termrecall" / "t3-bindings.json"


def _parse_instance(row: dict) -> InstanceKey:
    if not isinstance(row, dict) or not {"boot_id", "pid", "start_time"} <= set(row):
        raise ValueError
    return InstanceKey(row["boot_id"], row["pid"], row["start_time"])


def _parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError
    moment = datetime.fromisoformat(value)
    if moment.utcoffset() is None:
        raise ValueError
    return moment


def _decode(raw: bytes) -> BindingState:
    try:
        payload = json.loads(raw)
        if (not isinstance(payload, dict) or set(payload) != {"version", "bindings", "refusals"}
                or type(payload["version"]) is not int or payload["version"] != 1):
            raise ValueError
        rows, refusal_rows = payload["bindings"], payload["refusals"]
        if not isinstance(rows, list) or not isinstance(refusal_rows, list):
            raise ValueError
        if len(rows) > _MAX_BINDINGS or len(refusal_rows) > _MAX_REFUSALS:
            raise ValueError
        bindings, instances, references = [], set(), set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {
                "boot_id", "pid", "start_time", "tool", "environment_id", "thread_id", "bound_at",
            }:
                raise ValueError
            binding = T3Binding(
                _parse_instance(row), row["tool"],
                T3ThreadReference(row["environment_id"], row["thread_id"]),
                _parse_timestamp(row["bound_at"]),
            )
            if binding.instance in instances or binding.reference in references:
                raise ValueError
            instances.add(binding.instance)
            references.add(binding.reference)
            bindings.append(binding)
        refusals, seen = [], set()
        for row in refusal_rows:
            if not isinstance(row, dict) or set(row) != {
                "boot_id", "pid", "start_time", "tool", "reason", "detail", "recorded_at",
            }:
                raise ValueError
            refusal = T3Refusal(
                _parse_instance(row), row["tool"], RefusalReason(row["reason"]),
                row["detail"], _parse_timestamp(row["recorded_at"]),
            )
            if refusal.instance in seen:
                raise ValueError
            seen.add(refusal.instance)
            refusals.append(refusal)
        return BindingState(tuple(bindings), tuple(refusals))
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid or unsupported T3 bindings file") from exc


def _load(directory: int, name: str) -> BindingState:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return BindingState()
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise ValueError("T3 bindings must be a private owned regular file")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("T3 bindings exceed their size limit")
    return _decode(raw)


def _encode(state: BindingState) -> bytes:
    payload = {
        "version": 1,
        "bindings": [{
            "boot_id": binding.instance.boot_id,
            "pid": binding.instance.pid,
            "start_time": binding.instance.start_time,
            "tool": binding.tool,
            "environment_id": binding.reference.environment_id,
            "thread_id": binding.reference.thread_id,
            "bound_at": binding.bound_at.isoformat(),
        } for binding in state.bindings],
        "refusals": [{
            "boot_id": refusal.instance.boot_id,
            "pid": refusal.instance.pid,
            "start_time": refusal.instance.start_time,
            "tool": refusal.tool,
            "reason": refusal.reason.value,
            "detail": refusal.detail,
            "recorded_at": refusal.recorded_at.isoformat(),
        } for refusal in state.refusals],
    }
    data = json.dumps(payload, ensure_ascii=True).encode("ascii")
    if len(data) > _MAX_BYTES:
        raise ValueError("T3 bindings exceed their size limit")
    return data


def load_binding_state(path: Path) -> BindingState:
    """Read the private bindings file, or an empty state when it is absent."""
    try:
        directory, _ = _open_dir_chain(path.parent)
    except FileNotFoundError:
        return BindingState()
    try:
        _validate_parent_fd(directory, os.getuid())
        return _load(directory, path.name)
    finally:
        os.close(directory)


def _write_state(path: Path, state: BindingState) -> None:
    uid = os.getuid()
    ensure_parent_directory(path, uid, durable=True)
    directory, _ = _open_dir_chain(path.parent)
    try:
        _validate_parent_fd(directory, uid)
        fcntl.flock(directory, fcntl.LOCK_EX)
        atomic_write(path, _encode(state), 0o600, uid)
    finally:
        os.close(directory)


def _apply_decision(
    bindings: Sequence[T3Binding], decision: T3Binding | T3Refusal,
) -> list[T3Binding]:
    """Fold one decision into the working set without ever duplicating."""
    if isinstance(decision, T3Binding):
        # One record per instance and one record per thread: a stale holder of
        # the same thread is replaced rather than duplicated.
        return [
            binding for binding in bindings
            if binding.instance != decision.instance and binding.reference != decision.reference
        ] + [decision]
    if decision.reason in _NEGATIVE_THREAD_REASONS:
        # Provider state now contradicts this instance's stored binding.
        return [binding for binding in bindings if binding.instance != decision.instance]
    return list(bindings)


def _prune(
    bindings: Sequence[T3Binding], state_reader: T3StateReader,
) -> tuple[list[T3Binding], tuple[T3Binding, ...]]:
    """Drop stored bindings whose thread T3 no longer records as active.

    An unreadable state directory is inconclusive, so nothing is dropped.
    """
    kept: list[T3Binding] = []
    pruned: list[T3Binding] = []
    for binding in bindings:
        try:
            state = state_reader.thread_state(binding.reference.thread_id)
        except StateUnavailable:
            return list(bindings), ()
        (pruned if state is not ThreadState.ACTIVE else kept).append(binding)
    return kept, tuple(pruned)


def _collect_refusals(
    previous: Sequence[T3Refusal], decisions: Sequence[T3Binding | T3Refusal],
    bindings: Sequence[T3Binding],
) -> tuple[T3Refusal, ...]:
    bound = {binding.instance for binding in bindings}
    refusals: list[T3Refusal] = []
    for decision in decisions:
        if isinstance(decision, T3Refusal) and decision.instance not in bound:
            refusals.append(decision)
    for refusal in previous:
        if refusal.instance not in bound and all(other.instance != refusal.instance for other in refusals):
            refusals.append(refusal)
    return tuple(refusals[:_MAX_REFUSALS])


def bind_observation(
    observation: AgentSnapshot,
    *,
    path: Path | None = None,
    evidence_reader: EvidenceReader | None = None,
    state_reader: T3StateReader | None = None,
    current_boot_id: str | None = None,
    now: datetime | None = None,
) -> BindResult:
    """Bind every observed instance that provider evidence verifies.

    Never launches anything and never opens a browser. Writes one private
    file next to the observation and returns the decisions it recorded.
    """
    from termrecall.paths import read_boot_id

    target = binding_path() if path is None else path
    reader = default_evidence_reader() if evidence_reader is None else evidence_reader
    state = default_state_reader() if state_reader is None else state_reader
    boot_id = read_boot_id() if current_boot_id is None else current_boot_id
    moment = datetime.now(timezone.utc) if now is None else now

    existing = load_binding_state(target)
    kept, pruned = _prune(existing.bindings, state)
    working = list(kept)
    decisions: list[T3Binding | T3Refusal] = []
    for row in observation.rows:
        key = InstanceKey(observation.boot_id, row.pid, row.start_time)
        decision = evaluate_instance(
            key, row.tool,
            current_boot_id=boot_id,
            evidence_reader=reader,
            state_reader=state,
            # Grow within the run so two instances can never claim one thread.
            existing=working,
            now=moment,
        )
        decisions.append(decision)
        working = _apply_decision(working, decision)

    if len(working) > _MAX_BINDINGS:
        raise ValueError("T3 binding limit reached")
    updated = BindingState(tuple(working), _collect_refusals(existing.refusals, decisions, working))
    if updated != existing:
        _write_state(target, updated)
    return BindResult(tuple(decisions), updated.bindings, updated.refusals, pruned)
