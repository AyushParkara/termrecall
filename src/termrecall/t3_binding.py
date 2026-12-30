# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind a durably observed T3-managed agent process to a provider-verified thread.

Evidence rule
-------------
A binding is written only when every step below is satisfied by provider
evidence read from the observed process itself or from T3 Code's own state:

1. the observation belongs to the current boot;
2. the observed process still exists with the same PID *and* start time;
3. that process's own environment carries exactly one ``T3CODE_THREAD_ID``;
4. no readable ancestor process carries that same thread id and the kernel
   confirms that an ancestor holds T3's exclusive server ownership lock for
   the selected state directory;
5. that thread id, with T3's recorded environment id, forms an exact
   :class:`~termrecall.t3_reference.T3ThreadReference`;
6. T3's own state records the thread and does not mark it ended;
7. this instance holds no other reference, and no other instance that cannot
   be proven dead already holds this thread.

Process name, working directory, ancestry *labels* and recency are discovery
hints only. Binding requires the provider thread id, provider state and the
kernel's evidence connecting that state directory to the live process tree.

Binding is data only: nothing here opens a browser or launches anything.

Known limitation
----------------
A thread id that the product's own
:class:`~termrecall.t3_reference.T3ThreadReference` cannot represent is refused
with :attr:`RefusalReason.MALFORMED_THREAD_ID` and a diagnostic saying whether
T3 state still records the thread.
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

from termrecall.agent_inventory import valid_agent_process_name
from termrecall.agent_snapshot import AgentSnapshot
from termrecall.lifecycle_fs import (
    UnsafeLifecyclePath, _open_dir_chain, _validate_parent_fd, atomic_write, ensure_parent_directory,
)
from termrecall.processes import (
    ProcessFilesystemError, ProcessInspectionError, _read_process_stat, read_process_start_time,
)
from termrecall.t3_reference import T3ThreadReference, is_thread_identifier

_MAX_BYTES = 262_144
_MAX_BINDINGS = 256
_MAX_REFUSALS = 256
_MAX_ENVIRON_BYTES = 4 * 1024 * 1024
_MAX_ENVIRONMENT_ID_BYTES = 256
_MAX_DETAIL_CHARS = 200
_MAX_ANCESTORS = 48
_MAX_LOCK_TABLE_BYTES = 2_097_152
_THREAD_ID_VARIABLE = b"T3CODE_THREAD_ID="
_BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class RefusalReason(StrEnum):
    """Why an observed instance was not bound to a thread."""

    OBSERVATION_NOT_CURRENT_BOOT = "observation-not-current-boot"
    UNSUPPORTED_PLATFORM = "unsupported-platform"
    BOOT_ID_UNAVAILABLE = "boot-id-unavailable"
    PROCESS_GONE = "process-gone"
    PROCESS_IDENTITY_CHANGED = "process-identity-changed"
    PROCESS_EVIDENCE_UNREADABLE = "process-evidence-unreadable"
    NO_AUTHORITATIVE_THREAD_LINK = "no-authoritative-thread-link"
    AMBIGUOUS_THREAD_LINK = "ambiguous-thread-link"
    INHERITED_THREAD_LINK = "inherited-thread-link"
    MALFORMED_THREAD_ID = "malformed-thread-id"
    STATE_UNREADABLE = "state-unreadable"
    ENVIRONMENT_ID_UNAVAILABLE = "environment-id-unavailable"
    THREAD_NOT_IN_PROVIDER_STATE = "thread-not-in-provider-state"
    THREAD_ENDED = "thread-ended"
    PROVIDER_ORIGIN_UNVERIFIED = "provider-origin-unverified"
    INSTANCE_ALREADY_BOUND = "instance-already-bound"
    THREAD_BOUND_TO_LIVE_INSTANCE = "thread-bound-to-live-instance"
    INCUMBENT_EVIDENCE_UNREADABLE = "incumbent-evidence-unreadable"
    BINDING_STATE_UNREADABLE = "binding-state-unreadable"
    BINDING_STATE_LOCKED = "binding-state-locked"
    BINDING_STATE_UNWRITABLE = "binding-state-unwritable"
    BINDING_LIMIT_REACHED = "binding-limit-reached"
    MALFORMED_OBSERVATION = "malformed-observation"


class ThreadState(StrEnum):
    """What T3's own state records about a thread."""

    ACTIVE = "active"
    ENDED = "ended"
    UNKNOWN = "unknown"


class Liveness(StrEnum):
    """What the evidence says about a stored instance, never a guess."""

    LIVE = "live"
    DEAD = "dead"
    UNKNOWN = "unknown"


def _detail(text: object) -> str:
    value = str(text).replace("\n", " ").strip()
    if not value:
        return "no diagnostic"
    if not value.isprintable():
        return "unprintable diagnostic"
    return value[:_MAX_DETAIL_CHARS]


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
class RejectedObservation:
    """One observed row that could not even be evaluated."""

    index: int
    tool: str
    reason: RefusalReason
    detail: str

    def __post_init__(self) -> None:
        if type(self.index) is not int or self.index < 0:
            raise ValueError("rejection index must be a non-negative integer")
        if not isinstance(self.reason, RefusalReason):
            raise ValueError("rejection requires a known reason")
        if not isinstance(self.detail, str) or not self.detail or not self.detail.isprintable():
            raise ValueError("rejection detail must be non-empty printable text")
        if len(self.detail) > _MAX_DETAIL_CHARS:
            raise ValueError("rejection detail exceeds its length limit")


@dataclass(frozen=True, slots=True)
class ProcessEvidence:
    """What one live process says about itself.

    ``inherited_from`` names the nearest ancestor that already carries the same
    thread id, which proves this process is not the instance T3 launched.
    """

    start_time: int
    thread_id: str | None
    inherited_from: int | None = None
    ancestors: tuple[tuple[int, int], ...] = ()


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


class BindingStateError(Exception):
    """The private bindings file could not be read, locked, or written."""

    def __init__(self, reason: RefusalReason, detail: str) -> None:
        super().__init__(f"{reason}: {_detail(detail)}")
        self.reason = reason
        self.detail = _detail(detail)


EvidenceReader = Callable[[int], ProcessEvidence]


class T3StateReader:
    """Seam over T3 Code's own local state."""

    def environment_id(self) -> str:
        raise NotImplementedError

    def thread_state(self, thread_id: str) -> ThreadState:
        raise NotImplementedError

    def verify_origin(self, instance: InstanceKey, evidence: ProcessEvidence) -> None:
        """Require provider-specific correspondence to this process instance."""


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


def _thread_ids(raw: bytes) -> set[str]:
    """Every ASCII thread id in an environment block, unusable values dropped."""
    values = set()
    for entry in raw.split(b"\0"):
        if not entry.startswith(_THREAD_ID_VARIABLE):
            continue
        try:
            values.add(entry[len(_THREAD_ID_VARIABLE):].decode("ascii"))
        except UnicodeDecodeError:
            continue
    return values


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


def _thread_ancestry(
    pid: int, start_time: int, thread_id: str, proc_root: Path,
) -> tuple[int | None, tuple[tuple[int, int], ...]]:
    """Return the nearest carrier and the readable, identity-checked ancestry."""
    seen = {pid}
    ancestors: list[tuple[int, int]] = []
    current, current_start = pid, start_time
    for _ in range(_MAX_ANCESTORS):
        try:
            stat = _read_process_stat(current, proc_root)
            parent = stat.parent
            if stat.start != current_start or parent <= 0 or parent in seen:
                break
            parent_start = read_process_start_time(parent, proc_root)
            if parent_start > current_start:
                break
            raw = _read_environ(parent, proc_root)
            if read_process_start_time(parent, proc_root) != parent_start:
                break
        except (OSError, ProcessInspectionError, EvidenceUnavailable):
            break
        if thread_id in _thread_ids(raw):
            return parent, tuple(ancestors)
        ancestors.append((parent, parent_start))
        seen.add(parent)
        current, current_start = parent, parent_start
    return None, tuple(ancestors)


def linux_process_evidence(pid: int, proc_root: Path = Path("/proc")) -> ProcessEvidence:
    """Read start time, thread id and inheritance from one live Linux process."""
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
    thread_id = _thread_id_from_environ(_read_environ(pid, proc_root), pid)
    if thread_id is None:
        return ProcessEvidence(start_time, None)
    inherited_from, ancestors = _thread_ancestry(pid, start_time, thread_id, proc_root)
    return ProcessEvidence(start_time, thread_id, inherited_from, ancestors)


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
    timeout: float = 5.0
    proc_root: Path = Path("/proc")

    def verify_origin(self, instance: InstanceKey, evidence: ProcessEvidence) -> None:
        try:
            owner = self._owner_pid()
            ancestor_start = dict(evidence.ancestors).get(owner)
            if (ancestor_start is not None and read_process_start_time(owner, self.proc_root) == ancestor_start
                    and read_process_start_time(instance.pid, self.proc_root) == instance.start_time):
                return
        except (OSError, ProcessInspectionError):
            pass
        raise StateUnavailable(
            RefusalReason.PROVIDER_ORIGIN_UNVERIFIED,
            "no verified ancestor holds the T3 server lock for the selected provider state",
        )

    def _owner_pid(self) -> int:
        lock = (self.state_dir / "server-owner.sqlite").stat(follow_symlinks=False)
        if not stat.S_ISREG(lock.st_mode) or lock.st_uid != os.getuid():
            return 0
        identity = (os.major(lock.st_dev), os.minor(lock.st_dev), lock.st_ino)
        with (self.proc_root / "locks").open("rb") as body:
            locks = body.read(_MAX_LOCK_TABLE_BYTES + 1)
        if len(locks) > _MAX_LOCK_TABLE_BYTES:
            return 0
        owners: set[int] = set()
        for line in locks.splitlines():
            fields = line.split()
            if len(fields) < 8 or fields[1:4] != [b"POSIX", b"ADVISORY", b"WRITE"]:
                continue
            try:
                major, minor, inode = fields[5].split(b":")
                if (int(major, 16), int(minor, 16), int(inode)) == identity:
                    owners.add(int(fields[4]))
            except ValueError:
                continue
        return owners.pop() if len(owners) == 1 else 0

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
        if not is_thread_identifier(value):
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
            connection = sqlite3.connect(uri, uri=True, timeout=self.timeout)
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
    return Path(os.environ.get("T3CODE_HOME") or Path.home() / ".t3") / "userdata"


def default_state_reader() -> T3StateReader:
    return SqliteT3State(default_state_dir())


# ---------------------------------------------------------------------------
# The evidence rule
# ---------------------------------------------------------------------------


def _liveness(key: InstanceKey, current_boot_id: str, evidence_reader: EvidenceReader) -> Liveness:
    """Prove whether a stored instance still exists; never guess."""
    if key.boot_id != current_boot_id:
        return Liveness.DEAD  # A process from another boot cannot be this one.
    try:
        evidence = evidence_reader(key.pid)
    except EvidenceUnavailable as exc:
        return Liveness.DEAD if exc.reason is RefusalReason.PROCESS_GONE else Liveness.UNKNOWN
    except Exception:
        return Liveness.UNKNOWN
    if not isinstance(evidence, ProcessEvidence) or type(evidence.start_time) is not int:
        return Liveness.UNKNOWN
    return Liveness.DEAD if evidence.start_time != key.start_time else Liveness.LIVE


def _unrepresentable(state_reader: T3StateReader, environment_id: object, thread_id: object) -> str:
    """Say which identifier cannot form a reference, and whether T3 still records it.

    An identifier that the product's reference type cannot represent (for
    example one carrying a slash, whitespace or a control character) is
    refused, but the diagnostic must show that the refusal is a
    representability limit rather than missing provider evidence.
    """
    unusable = [
        name for name, value in (("thread id", thread_id), ("environment id", environment_id))
        if not is_thread_identifier(value)
    ]
    recorded = ""
    if isinstance(thread_id, str) and thread_id:
        try:
            state = state_reader.thread_state(thread_id)
        except Exception:
            state = None
        if state is ThreadState.ACTIVE:
            recorded = "; T3 state records this thread as active"
        elif state is ThreadState.ENDED:
            recorded = "; T3 state records this thread as ended"
    return (
        f"the {' and '.join(unusable) or 'thread reference'} cannot form an exact T3 thread reference"
        f"{recorded}"
    )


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
    Raises :class:`ValueError` for an instance key or tool name this module
    cannot represent; :func:`bind_observation` rejects those rows instead.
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
    except Exception as exc:  # A foreign reader must not crash the run.
        return refuse(
            RefusalReason.PROCESS_EVIDENCE_UNREADABLE,
            f"evidence reader failed: {type(exc).__name__}",
        )
    if not isinstance(evidence, ProcessEvidence):
        return refuse(RefusalReason.PROCESS_EVIDENCE_UNREADABLE, "evidence reader returned an unusable result")
    if type(evidence.start_time) is not int or evidence.start_time != instance.start_time:
        return refuse(
            RefusalReason.PROCESS_IDENTITY_CHANGED,
            f"pid {instance.pid} now belongs to a different process instance",
        )
    if evidence.inherited_from is not None:
        return refuse(
            RefusalReason.INHERITED_THREAD_LINK,
            f"ancestor pid {evidence.inherited_from} already carries this thread id; "
            f"pid {instance.pid} inherited it and is not the instance T3 launched",
        )
    if evidence.thread_id is None:
        return refuse(
            RefusalReason.NO_AUTHORITATIVE_THREAD_LINK,
            f"process {instance.pid} carries no {_THREAD_ID_VARIABLE.decode()} in its environment",
        )
    if not isinstance(evidence.thread_id, str):
        return refuse(RefusalReason.MALFORMED_THREAD_ID, "the recorded thread id is not text")

    try:
        environment_id = state_reader.environment_id()
    except StateUnavailable as exc:
        return refuse(exc.reason, exc.detail)
    except Exception as exc:  # A foreign reader must not crash the run.
        return refuse(RefusalReason.STATE_UNREADABLE, f"state reader failed: {type(exc).__name__}")

    try:
        reference = T3ThreadReference(environment_id, evidence.thread_id)
    except (TypeError, ValueError):
        return refuse(RefusalReason.MALFORMED_THREAD_ID, _unrepresentable(state_reader, environment_id, evidence.thread_id))

    try:
        state = state_reader.thread_state(reference.thread_id)
    except StateUnavailable as exc:
        return refuse(exc.reason, exc.detail)
    except Exception as exc:  # A foreign reader must not crash the run.
        return refuse(RefusalReason.STATE_UNREADABLE, f"state reader failed: {type(exc).__name__}")
    if state is ThreadState.UNKNOWN:
        return refuse(
            RefusalReason.THREAD_NOT_IN_PROVIDER_STATE,
            "T3 state does not record this thread",
        )
    if state is ThreadState.ENDED:
        return refuse(RefusalReason.THREAD_ENDED, "T3 state marks this thread as ended")
    try:
        state_reader.verify_origin(instance, evidence)
    except StateUnavailable as exc:
        return refuse(exc.reason, exc.detail)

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
        liveness = _liveness(binding.instance, current_boot_id, evidence_reader)
        if liveness is Liveness.LIVE:
            return refuse(
                RefusalReason.THREAD_BOUND_TO_LIVE_INSTANCE,
                f"this thread is already bound to live pid {binding.instance.pid}",
            )
        if liveness is Liveness.UNKNOWN:
            return refuse(
                RefusalReason.INCUMBENT_EVIDENCE_UNREADABLE,
                f"pid {binding.instance.pid} holds this thread and cannot be proven dead; "
                "release the stored binding to bind another instance",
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
    """What one run decided and what the private file now holds.

    ``bindings`` and ``refusals`` describe the stored state after the run, or
    the state a dry run would store. ``persisted`` is false when nothing was
    written, in which case ``decisions`` are refusals and ``error`` says why.
    """

    decisions: tuple[T3Binding | T3Refusal, ...]
    bindings: tuple[T3Binding, ...]
    refusals: tuple[T3Refusal, ...]
    pruned: tuple[T3Binding, ...] = ()
    rejected: tuple[RejectedObservation, ...] = ()
    persisted: bool = True
    dry_run: bool = False
    error: str | None = None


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


def _open_state_directory(path: Path, *, create: bool) -> int | None:
    """Open the state directory, or return None when it does not exist yet."""
    uid = os.getuid()
    try:
        if create:
            ensure_parent_directory(path, uid, durable=True)
        directory, _ = _open_dir_chain(path.parent)
    except FileNotFoundError:
        return None
    except (OSError, UnsafeLifecyclePath) as exc:
        raise BindingStateError(
            RefusalReason.BINDING_STATE_UNREADABLE, f"cannot open {path.parent}: {exc}"
        ) from exc
    try:
        _validate_parent_fd(directory, uid)
    except UnsafeLifecyclePath as exc:
        os.close(directory)
        raise BindingStateError(
            RefusalReason.BINDING_STATE_UNREADABLE, f"unsafe bindings directory {path.parent}: {exc}"
        ) from exc
    return directory


def _lock(directory: int, path: Path) -> None:
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise BindingStateError(
            RefusalReason.BINDING_STATE_LOCKED, "another run holds the T3 bindings lock"
        ) from exc
    except OSError as exc:
        raise BindingStateError(
            RefusalReason.BINDING_STATE_UNREADABLE, f"cannot lock {path.parent}: {exc.strerror}"
        ) from exc


def _read_state(directory: int, path: Path) -> BindingState:
    try:
        return _load(directory, path.name)
    except (OSError, ValueError) as exc:
        raise BindingStateError(
            RefusalReason.BINDING_STATE_UNREADABLE, f"cannot read {path}: {exc}"
        ) from exc


def _write_state(path: Path, state: BindingState) -> None:
    try:
        atomic_write(path, _encode(state), 0o600, os.getuid())
    except (OSError, UnsafeLifecyclePath, ValueError) as exc:
        raise BindingStateError(
            RefusalReason.BINDING_STATE_UNWRITABLE, f"cannot write {path}: {exc}"
        ) from exc


def load_binding_state(path: Path) -> BindingState:
    """Read the private bindings file, or an empty state when it is absent.

    Raises :class:`BindingStateError` when the file exists but cannot be used;
    an unreadable file is never silently replaced.
    """
    directory = _open_state_directory(path, create=False)
    if directory is None:
        return BindingState()
    try:
        return _read_state(directory, path)
    finally:
        os.close(directory)


def release_thread_binding(
    path: Path, reference: T3ThreadReference, *, dry_run: bool = False,
) -> tuple[T3Binding, ...]:
    """Explicit operator action: drop stored bindings for one exact reference.

    This is the only way a thread held by another instance can be released.
    Nothing else in this module removes a binding on its own.
    """
    if not isinstance(reference, T3ThreadReference):
        raise ValueError("release requires an exact T3 thread reference")
    directory = _open_state_directory(path, create=False)
    if directory is None:
        return ()
    try:
        _lock(directory, path)
        existing = _read_state(directory, path)
        released = tuple(binding for binding in existing.bindings if binding.reference == reference)
        if not released or dry_run:
            return released
        updated = BindingState(
            tuple(binding for binding in existing.bindings if binding.reference != reference),
            existing.refusals,
        )
        _write_state(path, updated)
        return released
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
    return list(bindings)


def _prune(
    bindings: Sequence[T3Binding], state_reader: T3StateReader,
) -> tuple[list[T3Binding], tuple[T3Binding, ...]]:
    """Drop stored bindings whose thread T3 no longer records as active.

    An unreadable state directory is inconclusive, so nothing is dropped.
    """
    if not bindings:
        return [], ()
    try:
        environment_id = state_reader.environment_id()
    except Exception:
        return list(bindings), ()
    kept: list[T3Binding] = []
    pruned: list[T3Binding] = []
    for binding in bindings:
        if binding.reference.environment_id != environment_id:
            kept.append(binding)
            continue
        try:
            state = state_reader.thread_state(binding.reference.thread_id)
        except StateUnavailable:
            return list(bindings), ()
        except Exception:
            return list(bindings), ()
        (pruned if state is not ThreadState.ACTIVE else kept).append(binding)
    return kept, tuple(pruned)


def _reclaim_dead(
    bindings: Sequence[T3Binding], current_boot_id: str, evidence_reader: EvidenceReader,
) -> tuple[list[T3Binding], tuple[T3Binding, ...]]:
    """Drop bindings whose instance is provably gone, keeping every other one."""
    kept: list[T3Binding] = []
    reclaimed: list[T3Binding] = []
    for binding in bindings:
        target = reclaimed if _liveness(binding.instance, current_boot_id, evidence_reader) is Liveness.DEAD else kept
        target.append(binding)
    return kept, tuple(reclaimed)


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


def _instance_keys(observation: AgentSnapshot) -> tuple[list[tuple[InstanceKey, str]], list[RejectedObservation]]:
    """Turn observed rows into instance keys, rejecting unusable rows.

    A row this module cannot represent is rejected with a reason; it never
    becomes a binding and never aborts the run.
    """
    keys: list[tuple[InstanceKey, str]] = []
    rejected: list[RejectedObservation] = []
    boot_id = getattr(observation, "boot_id", None)
    rows = getattr(observation, "rows", ())
    if not isinstance(rows, (tuple, list)):
        rejected.append(RejectedObservation(
            0, "observation", RefusalReason.MALFORMED_OBSERVATION, "observation rows are not a sequence",
        ))
        return keys, rejected
    for index, row in enumerate(rows):
        tool = getattr(row, "tool", None)
        label = tool if isinstance(tool, str) and tool.isprintable() else f"row {index}"
        try:
            if not valid_agent_process_name(tool):
                raise ValueError("observed tool is not a valid agent process name")
            key = InstanceKey(boot_id, getattr(row, "pid", None), getattr(row, "start_time", None))
        except (AttributeError, TypeError, ValueError) as exc:
            rejected.append(RejectedObservation(
                index, label[:64], RefusalReason.MALFORMED_OBSERVATION, _detail(exc),
            ))
            continue
        keys.append((key, tool))
    return keys, rejected


def _refuse_all(
    keys: Sequence[tuple[InstanceKey, str]], reason: RefusalReason, detail: str, moment: datetime,
) -> tuple[T3Refusal, ...]:
    return tuple(T3Refusal(key, tool, reason, _detail(detail), moment) for key, tool in keys)


def bind_observation(
    observation: AgentSnapshot,
    *,
    path: Path | None = None,
    evidence_reader: EvidenceReader | None = None,
    state_reader: T3StateReader | None = None,
    current_boot_id: str | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
) -> BindResult:
    """Bind every observed instance that provider evidence verifies.

    Never launches anything and never opens a browser. Holds the private
    bindings lock across the whole read-decide-write cycle, writes at most one
    private file, and returns every decision it recorded. Nothing here raises
    for an unusable state file, a locked file, or a malformed observation row.
    """
    from termrecall.paths import read_boot_id

    target = binding_path() if path is None else path
    reader = default_evidence_reader() if evidence_reader is None else evidence_reader
    state = default_state_reader() if state_reader is None else state_reader
    moment = datetime.now(timezone.utc) if now is None else now
    if moment.utcoffset() is None:
        raise ValueError("binding timestamps must be timezone aware")

    keys, rejected = _instance_keys(observation)

    def failure(reason: RefusalReason, detail: str) -> BindResult:
        return BindResult(
            decisions=_refuse_all(keys, reason, detail, moment),
            bindings=(), refusals=(), rejected=tuple(rejected),
            persisted=False, dry_run=dry_run, error=f"{reason}: {_detail(detail)}",
        )

    if current_boot_id is None:
        try:
            boot_id = read_boot_id()
        except (OSError, NotImplementedError, ValueError) as exc:
            return failure(RefusalReason.BOOT_ID_UNAVAILABLE, f"cannot read the current boot id: {exc}")
    else:
        boot_id = current_boot_id

    directory: int | None = None
    try:
        directory = _open_state_directory(target, create=not dry_run)
        if directory is None:
            existing = BindingState()
        else:
            _lock(directory, target)
            existing = _read_state(directory, target)
    except BindingStateError as exc:
        if directory is not None:
            os.close(directory)
        return failure(exc.reason, exc.detail)
    except Exception as exc:  # An unusable private file must never crash a run.
        if directory is not None:
            os.close(directory)
        return failure(RefusalReason.BINDING_STATE_UNREADABLE, f"bindings state failed: {type(exc).__name__}")

    try:
        kept, pruned = _prune(existing.bindings, state)
        working = list(kept)
        pruned = list(pruned)
        if len(working) >= _MAX_BINDINGS:
            working, reclaimed = _reclaim_dead(working, boot_id, reader)
            pruned.extend(reclaimed)
        decisions: list[T3Binding | T3Refusal] = []
        for key, tool in keys:
            decision = evaluate_instance(
                key, tool,
                current_boot_id=boot_id,
                evidence_reader=reader,
                state_reader=state,
                # Grow within the run so two instances can never claim one thread.
                existing=working,
                now=moment,
            )
            candidate = _apply_decision(working, decision)
            if isinstance(decision, T3Binding) and len(candidate) > _MAX_BINDINGS:
                decision = T3Refusal(
                    key, tool, RefusalReason.BINDING_LIMIT_REACHED,
                    _detail(f"stored bindings are capped at {_MAX_BINDINGS}; release one first"), moment,
                )
                candidate = _apply_decision(working, decision)
            decisions.append(decision)
            working = candidate

        updated = BindingState(tuple(working), _collect_refusals(existing.refusals, decisions, working))
        persisted = not dry_run
        if persisted and updated != existing:
            _write_state(target, updated)
        return BindResult(
            tuple(decisions), updated.bindings, updated.refusals, tuple(pruned),
            tuple(rejected), persisted=persisted, dry_run=dry_run,
        )
    except BindingStateError as exc:
        return failure(exc.reason, exc.detail)
    except Exception as exc:  # A failing seam must never crash a run.
        return failure(RefusalReason.BINDING_STATE_UNWRITABLE, f"binding run failed: {type(exc).__name__}")
    finally:
        if directory is not None:
            os.close(directory)
