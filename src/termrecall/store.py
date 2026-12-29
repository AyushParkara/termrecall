# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

from termrecall.installer_probe import has_private_write_access
from termrecall.paths import create_private_directory_at
from termrecall.state_compat import strip_unknown_fields

from termrecall.model import (
    SCHEMA_VERSION,
    Outcome,
    OutcomeKind,
    RecoveryRecord,
    RestoreAttempt,
    ShellRecord,
    Snapshot,
    recovery_from_dict,
    recovery_to_dict,
    snapshot_from_dict,
    snapshot_to_dict,
)

MIGRATIONS: dict[int, Callable[[Mapping[str, object]], Mapping[str, object]]] = {}
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_RECOVERY_BYTES = 2 * 1024 * 1024
MAX_TOMBSTONE_BYTES = 4 * 1024
_CHECKPOINT_PREFIX = "checkpoint-"
_CHECKPOINT_SUFFIX = ".json"
_CHECKPOINT_DIGITS = 20
_MAX_CHECKPOINTS = 10
# ``_atomic_json_write`` creates exactly this shape of temporary name while it
# holds the exclusive store lock, so any leftover is an uncommitted write from
# a process that died before ``os.replace``.
_TEMPORARY_NAME = re.compile(r"\.tmp-[0-9a-f]{32}\Z")


class UnsafeStatePath(RuntimeError):
    """A state path failed ownership, mode, type, or symlink checks."""


class UnsupportedSchemaVersion(ValueError):
    """Persisted state cannot be decoded by this version."""


class CorruptStateError(ValueError):
    """A durable state file exists but cannot be parsed or decoded.

    Subclasses :class:`ValueError` so existing call sites that already treat a
    bad state file as a value error keep working.
    """


class UnwritableStateError(ValueError):
    """A durable state file must not be rewritten, truncated, or deleted.

    Raised when a destination holds a newer schema version, a field this build
    does not understand, or bytes this build cannot decode.  The file is left
    byte-for-byte untouched.
    """


def _unreadable(name: str, detail: str) -> CorruptStateError:
    return CorruptStateError(
        f"{name} is unreadable: {detail}. TermRecall left the file untouched; "
        f"move it aside (for example to {name}.corrupt) to continue."
    )


def _open_failure(name: str, exc: OSError) -> UnsafeStatePath:
    if exc.errno == errno.ELOOP:
        return UnsafeStatePath(f"refusing to follow {name}: it is a symbolic link")
    if exc.errno == errno.ENOTDIR:
        return UnsafeStatePath(f"cannot open {name}: a parent component is not a directory")
    if exc.errno in (errno.EACCES, errno.EPERM):
        return UnsafeStatePath(f"cannot open {name}: this user may not read it ({exc.strerror})")
    return UnsafeStatePath(f"cannot open {name}: {exc}")


class SnapshotStore:
    def __init__(
        self,
        state_dir: Path,
        *,
        create_parents: bool = False,
        root_boundary: Path | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.diagnostics: list[str] = []
        self._thread_lock = threading.RLock()
        self._transaction_depth = 0
        self._state_fd = self._open_state_directory(
            self.state_dir,
            create_parents=create_parents,
            root_boundary=root_boundary,
        )
        self._lock_fd = self._open_lock_file()
        self._closed = False
        with self._transaction():
            self._cleanup_stale_recovery_unlocked()
            self._cleanup_stale_temporaries_unlocked()

    def __enter__(self) -> SnapshotStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        with self._thread_lock:
            if self._closed:
                return
            if self._transaction_depth != 0:
                raise RuntimeError("cannot close SnapshotStore during a transaction")
            self._closed = True
            try:
                os.close(self._lock_fd)
            finally:
                os.close(self._state_fd)

    def write(self, snapshot: Snapshot) -> Path:
        with self._transaction():
            return self._write_unlocked(snapshot)

    def _write_unlocked(self, snapshot: Snapshot) -> Path:
        name = f"{_CHECKPOINT_PREFIX}{snapshot.generation:0{_CHECKPOINT_DIGITS}d}{_CHECKPOINT_SUFFIX}"
        payload = snapshot_to_dict(snapshot)
        self._atomic_json_write(
            name,
            payload,
            snapshot_from_dict,
            maximum=MAX_SNAPSHOT_BYTES,
            kind="snapshot",
            context="snapshot",
        )
        self._prune_checkpoints_unlocked()
        return self.state_dir / name

    def load_latest(self) -> Snapshot | None:
        with self._transaction():
            valid = self._load_valid_checkpoints_unlocked(newest_first=True)
            return valid[0] if valid else None

    def list_valid(self) -> Sequence[Snapshot]:
        with self._transaction():
            return tuple(reversed(self._load_valid_checkpoints_unlocked(newest_first=True)))

    def load_recovery(self) -> RecoveryRecord | None:
        with self._transaction():
            return self._load_recovery_unlocked()

    def read_recovery(self) -> RecoveryRecord | None:
        """Read persisted recovery without cleanup or file access-time updates."""
        with self._transaction():
            return self._load_recovery_unlocked(cleanup=False)

    @staticmethod
    def _resolved_shell_name(shell: ShellRecord) -> str:
        identity = shell.identity
        value = json.dumps((shell.shell_id, identity.boot_id, identity.pid, identity.start_time))
        return f"resolved-shell-{hashlib.sha256(value.encode()).hexdigest()}.json"

    @staticmethod
    def _validate_resolved_shell(payload: object) -> None:
        if payload != {"schema_version": SCHEMA_VERSION, "resolved": True}:
            raise ValueError("invalid resolved shell marker")

    def _shell_is_resolved_unlocked(self, shell: ShellRecord) -> bool:
        name = self._resolved_shell_name(shell)
        try:
            payload, _unknown = self._read_document(
                name, maximum=MAX_TOMBSTONE_BYTES, kind="resolved shell", context="resolved shell",
            )
        except FileNotFoundError:
            return False
        try:
            self._validate_resolved_shell(payload)
        except ValueError as exc:
            # Never treat an unreadable marker as "not resolved": that would
            # offer a shell the user already completed or discarded.
            raise _unreadable(name, str(exc)) from exc
        return True

    def unresolved_snapshot(self, snapshot: Snapshot) -> Snapshot:
        """Exclude completed or discarded process identities from reconciliation."""
        with self._transaction():
            shells = tuple(shell for shell in snapshot.shells if not self._shell_is_resolved_unlocked(shell))
            return replace(snapshot, shells=shells)

    def _load_recovery_unlocked(self, *, cleanup: bool = True) -> RecoveryRecord | None:
        try:
            payload, unknown = self._read_document(
                "recovery.json", maximum=MAX_RECOVERY_BYTES, kind="recovery", context="recovery",
                preserve_atime=not cleanup,
            )
        except FileNotFoundError:
            return None
        try:
            record = self._decode(payload, recovery_from_dict, source="recovery.json")
        except UnsupportedSchemaVersion:
            raise
        except (TypeError, ValueError) as exc:
            raise _unreadable("recovery.json", f"not a valid recovery record ({exc})") from exc
        if self._has_terminal_tombstone(record.workspace_id, preserve_atime=not cleanup):
            if cleanup and not unknown:
                os.unlink("recovery.json", dir_fd=self._state_fd)
                os.fsync(self._state_fd)
            return None
        return record

    def write_recovery(self, record: RecoveryRecord) -> None:
        with self._transaction():
            self._write_recovery_if_absent_unlocked(record)

    def _write_recovery_if_absent_unlocked(self, record: RecoveryRecord) -> None:
        try:
            self._read_json("recovery.json", maximum=MAX_RECOVERY_BYTES, kind="recovery")
        except FileNotFoundError:
            self._atomic_json_write(
                "recovery.json",
                recovery_to_dict(record),
                recovery_from_dict,
                maximum=MAX_RECOVERY_BYTES,
                kind="recovery",
                context="recovery",
            )

    def _update_recovery(
        self,
        record: RecoveryRecord,
        *,
        expected_workspace_id: str,
        expected_generation: int,
    ) -> None:
        with self._transaction():
            self._update_recovery_unlocked(
                record,
                expected_workspace_id=expected_workspace_id,
                expected_generation=expected_generation,
            )

    def _update_recovery_unlocked(
        self,
        record: RecoveryRecord,
        *,
        expected_workspace_id: str,
        expected_generation: int,
    ) -> None:
        current = self._load_recovery_unlocked()
        if current is None:
            raise ValueError("no unresolved recovery workspace")
        if current.workspace_id != expected_workspace_id or record.workspace_id != expected_workspace_id:
            raise ValueError("recovery workspace changed")
        if current.source_generation != expected_generation:
            raise ValueError("recovery source generation changed")
        if record.source_generation != expected_generation:
            raise ValueError("replacement recovery source generation changed")
        self._atomic_json_write(
            "recovery.json",
            recovery_to_dict(record),
            recovery_from_dict,
            maximum=MAX_RECOVERY_BYTES,
            kind="recovery",
            context="recovery",
        )

    def begin_attempt(
        self, attempt: RestoreAttempt, *, expected_record: RecoveryRecord | None = None,
    ) -> None:
        """Persist uncertainty before invoking a launcher with external side effects."""
        with self._transaction():
            record = self._load_recovery_unlocked()
            if record is None or record.workspace_id != attempt.workspace_id:
                raise ValueError("restore attempt workspace does not match recovery workspace")
            if expected_record is not None and expected_record != record:
                raise ValueError("recovery record changed before launch staging")
            if any(previous.attempt_id == attempt.attempt_id for previous in record.attempts):
                raise ValueError("restore attempt ID already exists")
            available = {item.item_id for item in record.items} - set(record.completed_item_ids)
            if attempt.outcomes or attempt.pending or not set(attempt.selected_item_ids) <= available:
                raise ValueError("restore attempt does not select available items")
            staged = replace(
                attempt,
                pending=True,
                outcomes=tuple(
                    Outcome(item_id, OutcomeKind.UNCERTAIN, "launch status uncertain")
                    for item_id in attempt.selected_item_ids
                ),
            )
            self._update_recovery_unlocked(
                replace(record, attempts=(*record.attempts, staged)),
                expected_workspace_id=record.workspace_id,
                expected_generation=record.source_generation,
            )

    def commit_outcomes(
        self,
        workspace_id: str,
        attempt: RestoreAttempt,
        outcomes: Sequence[Outcome],
    ) -> RecoveryRecord:
        with self._transaction():
            return self._commit_outcomes_unlocked(workspace_id, attempt, outcomes)

    def _commit_outcomes_unlocked(
        self,
        workspace_id: str,
        attempt: RestoreAttempt,
        outcomes: Sequence[Outcome],
    ) -> RecoveryRecord:
        record = self._load_recovery_unlocked()
        if record is None:
            raise ValueError("no unresolved recovery workspace")
        if workspace_id != record.workspace_id or attempt.workspace_id != workspace_id:
            raise ValueError("restore attempt workspace does not match recovery workspace")
        existing = next((entry for entry in record.attempts if entry.attempt_id == attempt.attempt_id), None)
        if existing and (
            not existing.pending or replace(existing, pending=False, outcomes=()) != attempt
        ):
            raise ValueError("restore attempt ID already exists")

        item_ids = {item.item_id for item in record.items}
        selected = set(attempt.selected_item_ids)
        if not selected <= item_ids:
            raise ValueError("selected item must exist in recovery items")
        materialized = tuple(outcomes)
        outcome_ids = [outcome.item_id for outcome in materialized]
        if len(outcome_ids) != len(set(outcome_ids)):
            raise ValueError("duplicate outcome item ID")
        if not set(outcome_ids) <= selected:
            raise ValueError("outcome item must be selected")
        if attempt.outcomes and tuple(attempt.outcomes) != materialized:
            raise ValueError("attempt outcomes do not match committed outcomes")

        committed_attempt = replace(attempt, outcomes=materialized)
        if existing is not None:
            attempts = tuple(
                committed_attempt if entry.attempt_id == attempt.attempt_id else entry for entry in record.attempts
            )
        else:
            attempts = (*record.attempts, committed_attempt)
        completed = list(record.completed_item_ids)
        for outcome in materialized:
            if outcome.kind in (OutcomeKind.SUCCESS, OutcomeKind.WARNING) and outcome.item_id not in completed:
                completed.append(outcome.item_id)
        updated = replace(
            record,
            attempts=attempts,
            completed_item_ids=tuple(completed),
        )
        self._update_recovery_unlocked(
            updated,
            expected_workspace_id=workspace_id,
            expected_generation=record.source_generation,
        )
        return updated

    def complete_or_discard(self, workspace_id: str, *, discard: bool) -> None:
        with self._transaction():
            self._complete_or_discard_unlocked(workspace_id, discard=discard)

    def _complete_or_discard_unlocked(self, workspace_id: str, *, discard: bool) -> None:
        record = self._load_recovery_unlocked()
        if record is None:
            raise ValueError("no unresolved recovery workspace")
        if record.workspace_id != workspace_id:
            raise ValueError("recovery workspace does not match")
        if not discard:
            item_ids = {item.item_id for item in record.items}
            if set(record.completed_item_ids) != item_ids:
                raise ValueError("all recovery items must be terminally successful")

        # Listing can decode a newer record for display. Completion and
        # discard remove it, so verify compatibility before writing any markers.
        self._assert_writable_destination(
            "recovery.json", maximum=MAX_RECOVERY_BYTES, kind="recovery", context="recovery",
        )

        disposition = "discarded" if discard else "completed"
        tombstone_name = "recovery-discard.json" if discard else "recovery-completion.json"
        tombstone: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "workspace_id": workspace_id,
            "disposition": disposition,
            "timestamp": time.time(),
        }
        for item in record.items:
            if not self._shell_is_resolved_unlocked(item.shell):
                self._atomic_json_write(
                    self._resolved_shell_name(item.shell),
                    {"schema_version": SCHEMA_VERSION, "resolved": True},
                    self._validate_resolved_shell,
                    maximum=MAX_TOMBSTONE_BYTES,
                    kind="resolved shell",
                    context="resolved shell",
                )
        self._atomic_json_write(
            tombstone_name,
            tombstone,
            self._validate_tombstone,
            maximum=MAX_TOMBSTONE_BYTES,
            kind="tombstone",
            context="tombstone",
        )
        os.unlink("recovery.json", dir_fd=self._state_fd)
        os.fsync(self._state_fd)

    def _open_lock_file(self) -> int:
        fd = os.open(
            ".store.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
            dir_fd=self._state_fd,
        )
        os.fchmod(fd, 0o600)
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            os.close(fd)
            raise UnsafeStatePath("unsafe state lock file")
        return fd

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        with self._thread_lock:
            if self._closed:
                raise RuntimeError("SnapshotStore is closed")
            outermost = self._transaction_depth == 0
            if outermost:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX)
            self._transaction_depth += 1
            try:
                yield
            finally:
                self._transaction_depth -= 1
                if outermost:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)

    @staticmethod
    def _open_state_directory(
        path: Path,
        *,
        create_parents: bool,
        root_boundary: Path | None,
    ) -> int:
        # ``Path.absolute()`` does NOT normalize ``..`` components, so a path
        # like ``/root/../victim/state`` would otherwise survive
        # ``relative_to`` and escape the declared ``root_boundary``.  We must
        # collapse ``..`` lexically WITHOUT following symlinks (the descriptor-
        # relative ``O_NOFOLLOW`` traversal below deliberately rejects symlinks
        # in the ancestry), so use ``os.path.normpath`` rather than
        # ``Path.resolve`` (which follows symlinks and would bypass that
        # protection).  ``..`` components that escape the filesystem root are
        # clamped by normpath; the boundary check then rejects the remainder.
        absolute = Path(os.path.normpath(str(path.absolute())))
        name = absolute.name
        if not name or name in (".", ".."):
            raise UnsafeStatePath("state directory must have a final component")
        if create_parents and root_boundary is None:
            raise UnsafeStatePath("state parent creation requires a root boundary")

        boundary = Path(os.path.normpath(str((root_boundary or Path(absolute.anchor)).absolute())))
        if ".." in absolute.relative_to(Path(absolute.anchor)).parts:
            raise UnsafeStatePath("state directory escapes filesystem root")
        try:
            relative = absolute.relative_to(boundary)
        except ValueError as exc:
            raise UnsafeStatePath("state directory is outside root boundary") from exc
        if not relative.parts:
            raise UnsafeStatePath("state directory must be below root boundary")
        if ".." in relative.parts:
            raise UnsafeStatePath("state directory escapes root boundary")

        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            parent_fd = os.open(boundary, flags)
        except OSError as exc:
            raise UnsafeStatePath(f"cannot open state root boundary {boundary}: {exc}") from exc
        try:
            if create_parents:
                SnapshotStore._validate_state_directory_fd(
                    parent_fd,
                    f"state root boundary {boundary}",
                    private=False,
                    path=boundary,
                )
            for index, component in enumerate(relative.parts):
                final = index == len(relative.parts) - 1
                target = absolute if final else boundary.joinpath(*relative.parts[: index + 1])
                label = f"state directory {target}"
                try:
                    next_fd = os.open(component, flags, dir_fd=parent_fd)
                except FileNotFoundError as exc:
                    if not final and not create_parents:
                        raise UnsafeStatePath(
                            f"cannot open {label}: {exc}"
                        ) from exc
                    try:
                        next_fd = create_private_directory_at(parent_fd, component)
                    except OSError as create_exc:
                        raise UnsafeStatePath(
                            f"cannot create {label}: {create_exc}"
                        ) from create_exc
                except OSError as exc:
                    try:
                        link = os.stat(component, dir_fd=parent_fd, follow_symlinks=False)
                    except OSError:
                        link = None
                    if link is not None and stat.S_ISLNK(link.st_mode):
                        reason = "it is a symbolic link"
                    elif exc.errno == errno.ELOOP:
                        reason = "it is a symbolic link"
                    elif exc.errno == errno.ENOTDIR:
                        reason = "it is not a directory"
                    else:
                        reason = str(exc)
                    raise UnsafeStatePath(f"cannot open {label}: {reason}") from exc
                try:
                    if create_parents or final:
                        SnapshotStore._validate_state_directory_fd(
                            next_fd,
                            label,
                            private=final,
                            path=target,
                        )
                except BaseException:
                    os.close(next_fd)
                    raise
                os.close(parent_fd)
                parent_fd = next_fd
            state_fd = parent_fd
            parent_fd = -1
            return state_fd
        finally:
            if parent_fd >= 0:
                os.close(parent_fd)

    @staticmethod
    def _validate_state_directory_fd(
        fd: int,
        label: str,
        *,
        private: bool = True,
        path: Path | None = None,
    ) -> None:
        metadata = os.fstat(fd)
        problem: str | None = None
        mode = stat.S_IMODE(metadata.st_mode)
        if not stat.S_ISDIR(metadata.st_mode):
            problem = "is not a directory"
        elif metadata.st_uid != os.getuid():
            problem = "is owned by another user"
        elif private and mode != 0o700:
            remedy = f" (run: chmod 700 {path})" if path is not None else ""
            problem = f"has mode {mode:04o}; expected 0700{remedy}"
        elif not private and not has_private_write_access(fd, metadata):
            problem = "is writable outside a verified private user group"
        if problem is not None:
            raise UnsafeStatePath(f"{label} {problem}")

    def _atomic_json_write(
        self,
        destination: str,
        value: Mapping[str, object],
        decoder: Callable[[Mapping[str, object]], Any],
        *,
        maximum: int,
        kind: str,
        context: str | None = None,
    ) -> None:
        self._assert_writable_destination(destination, maximum=maximum, kind=kind, context=context)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > maximum:
            raise ValueError(f"serialized {kind} exceeds size limit {maximum}")
        decoded = json.loads(encoded)
        if not isinstance(decoded, Mapping):
            raise ValueError("encoded state must be an object")
        self._decode(decoded, decoder)

        temporary = f".tmp-{secrets.token_hex(16)}"
        fd: int | None = None
        try:
            fd = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=self._state_fd,
            )
            os.fchmod(fd, 0o600)
            metadata = os.fstat(fd)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise UnsafeStatePath("unsafe temporary state file")
            view = memoryview(encoded)
            while view:
                written = os.write(fd, view)
                if written == 0:
                    raise OSError("short write while persisting state")
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(
                temporary,
                destination,
                src_dir_fd=self._state_fd,
                dst_dir_fd=self._state_fd,
            )
            os.fsync(self._state_fd)
        except BaseException:
            if fd is not None:
                os.close(fd)
            self._remove_known_temporary(temporary)
            raise

    def _verify_existing_destination(self, name: str) -> bool:
        """Return whether ``name`` already exists, refusing unsafe objects."""
        try:
            metadata = os.stat(name, dir_fd=self._state_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(metadata.st_mode):
            raise UnsafeStatePath(f"refusing to overwrite {name}: it is not a regular file")
        if metadata.st_uid != os.getuid():
            raise UnsafeStatePath(f"refusing to overwrite {name}: it is owned by another user")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise UnsafeStatePath(
                f"refusing to overwrite {name}: its mode is "
                f"{stat.S_IMODE(metadata.st_mode):04o}; expected 0600"
            )
        return True

    def _assert_writable_destination(
        self, name: str, *, maximum: int, kind: str, context: str | None,
    ) -> None:
        """Refuse to overwrite a destination this build must leave untouched.

        A newer schema version, a field this build does not understand, or
        bytes this build cannot decode all mean the same thing: writing here
        would silently drop data the user still has on disk.
        """
        if not self._verify_existing_destination(name) or context is None:
            return
        try:
            payload = self._read_json(name, maximum=maximum, kind=kind)
        except (UnsafeStatePath, ValueError, OSError) as exc:
            raise UnwritableStateError(f"refusing to overwrite {name}: {exc}") from exc
        version = payload.get("schema_version")
        if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA_VERSION:
            raise UnwritableStateError(
                f"refusing to overwrite {name}: it was written by a different TermRecall "
                f"schema version ({version!r}); this build reads schema version "
                f"{SCHEMA_VERSION}. Upgrade or install the matching build, or move the "
                f"file aside. The file was left untouched."
            )
        _cleaned, unknown = strip_unknown_fields(payload, context)
        if unknown:
            raise UnwritableStateError(
                f"refusing to rewrite {name}: it contains field(s) this build does not "
                f"understand ({', '.join(unknown)}). Upgrade TermRecall or move the file "
                f"aside; the file was left untouched."
            )

    def _remove_known_temporary(self, name: str) -> None:
        try:
            metadata = os.stat(name, dir_fd=self._state_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.getuid():
            os.unlink(name, dir_fd=self._state_fd)

    def _cleanup_stale_recovery_unlocked(self) -> None:
        try:
            payload, unknown = self._read_document(
                "recovery.json", maximum=MAX_RECOVERY_BYTES, kind="recovery", context="recovery",
            )
        except FileNotFoundError:
            return
        except (UnsafeStatePath, OSError, ValueError) as exc:
            self.diagnostics.append(
                f"recovery.json could not be read and was left untouched: {exc}"
            )
            return
        try:
            record = self._decode(payload, recovery_from_dict, source="recovery.json")
        except UnsupportedSchemaVersion as exc:
            self.diagnostics.append(f"recovery.json was left untouched: {exc}")
            return
        except (TypeError, ValueError) as exc:
            self.diagnostics.append(
                f"recovery.json is not a valid recovery record and was left untouched: {exc}"
            )
            return
        if unknown:
            self.diagnostics.append(
                "recovery.json contains field(s) this build does not understand "
                f"({', '.join(unknown)}); it is read-only for this build"
            )
            return
        try:
            stale = self._has_terminal_tombstone(record.workspace_id)
        except (UnsafeStatePath, OSError, ValueError) as exc:
            self.diagnostics.append(
                f"recovery tombstone could not be verified; recovery.json was left untouched: {exc}"
            )
            return
        if stale:
            os.unlink("recovery.json", dir_fd=self._state_fd)
            os.fsync(self._state_fd)

    def _cleanup_stale_temporaries_unlocked(self) -> None:
        """Remove uncommitted temporary files left by a process that died.

        Only names this store creates under its exclusive lock are considered,
        and only when they are still private regular files owned by this user.
        A temporary file is by definition a write that never reached
        ``os.replace``, so removing it cannot lose committed state.
        """
        removed: list[str] = []
        for name in os.listdir(self._state_fd):
            if _TEMPORARY_NAME.fullmatch(name) is None:
                continue
            try:
                metadata = os.stat(name, dir_fd=self._state_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                self.diagnostics.append(
                    f"left unexpected temporary state file {name} untouched"
                )
                continue
            try:
                os.unlink(name, dir_fd=self._state_fd)
            except FileNotFoundError:
                continue
            removed.append(name)
        if removed:
            os.fsync(self._state_fd)
            self.diagnostics.append(
                "removed uncommitted temporary state file(s) left by an interrupted write: "
                + ", ".join(sorted(removed))
            )

    def _has_terminal_tombstone(self, workspace_id: str, *, preserve_atime: bool = False) -> bool:
        for name in ("recovery-completion.json", "recovery-discard.json"):
            try:
                payload, _unknown = self._read_document(
                    name, maximum=MAX_TOMBSTONE_BYTES, kind="tombstone", context="tombstone",
                    preserve_atime=preserve_atime,
                )
            except FileNotFoundError:
                continue
            try:
                validated = self._validate_tombstone(payload)
            except ValueError as exc:
                # An unreadable tombstone must never read as "no tombstone":
                # that would resurrect a workspace the user already finished.
                raise _unreadable(name, str(exc)) from exc
            if validated["workspace_id"] == workspace_id:
                return True
        return False

    def _read_document(
        self, name: str, *, maximum: int, kind: str, context: str, preserve_atime: bool = False,
    ) -> tuple[Mapping[str, object], tuple[str, ...]]:
        """Read a durable document and separate fields this build cannot decode."""
        payload = self._read_json(name, maximum=maximum, kind=kind, preserve_atime=preserve_atime)
        return strip_unknown_fields(payload, context)

    def _read_json(
        self, name: str, *, maximum: int, kind: str, preserve_atime: bool = False,
    ) -> Mapping[str, object]:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if preserve_atime:
            flags |= os.O_NOATIME
        try:
            fd = os.open(name, flags, dir_fd=self._state_fd)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise _open_failure(name, exc) from exc
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise UnsafeStatePath(f"refusing to read {name}: it is not a regular file")
            if metadata.st_uid != os.getuid():
                raise UnsafeStatePath(f"refusing to read {name}: it is owned by another user")
            if stat.S_IMODE(metadata.st_mode) != 0o600:
                raise UnsafeStatePath(
                    f"refusing to read {name}: its mode is "
                    f"{stat.S_IMODE(metadata.st_mode):04o}; expected 0600"
                )
            if metadata.st_size > maximum:
                raise _unreadable(name, f"serialized {kind} exceeds size limit {maximum}")
            chunks: list[bytes] = []
            remaining = maximum + 1
            while remaining:
                chunk = os.read(fd, min(65_536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if sum(map(len, chunks)) > maximum:
                raise _unreadable(name, f"serialized {kind} exceeds size limit {maximum}")
        finally:
            os.close(fd)
        raw = b"".join(chunks)
        try:
            value = json.loads(raw)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise _unreadable(name, f"not valid JSON ({exc})") from exc
        if not isinstance(value, Mapping):
            raise _unreadable(name, "persisted state must be an object")
        return value

    def _decode(
        self,
        payload: Mapping[str, object],
        decoder: Callable[[Mapping[str, object]], Any],
        *,
        source: str | None = None,
    ) -> Any:
        version = payload.get("schema_version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise _unreadable(source or "persisted state", "schema_version must be an integer")
        if version != SCHEMA_VERSION:
            migration = MIGRATIONS.get(version)
            if migration is None:
                detail = f"no migration for schema version {version}" if version < SCHEMA_VERSION else f"unsupported schema version {version}"
                raise UnsupportedSchemaVersion(
                    f"{source or 'persisted state'}: {detail}; this build reads schema "
                    f"version {SCHEMA_VERSION}. Install the TermRecall build that wrote "
                    f"this file, or move it aside. The file was left untouched."
                )
            payload = migration(payload)
        return decoder(payload)

    def _checkpoint_names(self) -> list[str]:
        names: list[str] = []
        for name in os.listdir(self._state_fd):
            if not name.startswith(_CHECKPOINT_PREFIX) or not name.endswith(_CHECKPOINT_SUFFIX):
                continue
            generation = name[len(_CHECKPOINT_PREFIX) : -len(_CHECKPOINT_SUFFIX)]
            if len(generation) == _CHECKPOINT_DIGITS and generation.isascii() and generation.isdigit():
                names.append(name)
        names.sort(reverse=True)
        return names

    def _load_valid_checkpoints_unlocked(self, *, newest_first: bool) -> list[Snapshot]:
        valid: list[Snapshot] = []
        for name in self._checkpoint_names():
            try:
                payload, unknown = self._read_document(
                    name, maximum=MAX_SNAPSHOT_BYTES, kind="snapshot", context="snapshot",
                )
                item = self._decode(payload, snapshot_from_dict, source=name)
            except UnsupportedSchemaVersion as exc:
                if not valid:
                    raise
                self.diagnostics.append(f"ignored older unsupported checkpoint {name}: {exc}")
                continue
            except (UnsafeStatePath, OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
                self.diagnostics.append(f"ignored invalid checkpoint {name}: {exc}")
                continue
            if unknown:
                self.diagnostics.append(
                    f"checkpoint {name} contains field(s) this build does not understand "
                    f"({', '.join(unknown)}); it is read-only for this build"
                )
            valid.append(item)
        if newest_first:
            return valid
        return list(reversed(valid))

    def _prune_checkpoints_unlocked(self) -> None:
        valid_names: list[str] = []
        for name in self._checkpoint_names():
            try:
                payload, unknown = self._read_document(
                    name, maximum=MAX_SNAPSHOT_BYTES, kind="snapshot", context="snapshot",
                )
                self._decode(payload, snapshot_from_dict, source=name)
            except (UnsafeStatePath, OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
                continue
            if unknown:
                # Never delete a document this build cannot fully represent.
                continue
            valid_names.append(name)
        removed = False
        for name in valid_names[_MAX_CHECKPOINTS:]:
            try:
                os.unlink(name, dir_fd=self._state_fd)
            except FileNotFoundError:
                continue
            removed = True
        if removed:
            os.fsync(self._state_fd)

    @staticmethod
    def _validate_tombstone(value: Mapping[str, object]) -> Mapping[str, object]:
        required = {"schema_version", "workspace_id", "disposition", "timestamp"}
        if set(value) != required or value["schema_version"] != SCHEMA_VERSION:
            raise ValueError("invalid recovery tombstone")
        if not isinstance(value["workspace_id"], str) or not value["workspace_id"]:
            raise ValueError("invalid recovery tombstone workspace")
        if value["disposition"] not in ("completed", "discarded"):
            raise ValueError("invalid recovery tombstone disposition")
        if isinstance(value["timestamp"], bool) or not isinstance(value["timestamp"], (int, float)):
            raise ValueError("invalid recovery tombstone timestamp")
        return value
