# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import inspect
import os
import shutil
import socket
import stat
import struct
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from termrecall.adapters.base import LaunchItem, TerminalAdapter
from termrecall.adapters.registry import SUPPORTED_ADAPTERS, WorkspaceAdapter, create_adapter
from termrecall.model import (
    MAX_ITEMS, MAX_OUTCOME_MESSAGE_CHARS, Outcome, OutcomeKind, RecoveryRecord,
    RestorationLevel, RestoreAttempt, ShellRecord, TerminationKind,
)
from termrecall.paths import create_private_directory_at, read_boot_id
from termrecall.processes import ProcessProbe, foreground_descendant_matches, identity_status, shell_child_matches
from termrecall.protocol import (
    ERROR_MESSAGES,
    FALLBACK_CHANGED_MESSAGE,
    FALLBACK_DIRECTORY_WARNING,
    FALLBACK_ERROR_BYTES,
    MAX_MESSAGE_BYTES,
    RESTORE_OPTIONS_PAGE_SIZE,
    ErrorCode,
    DiscardRequest,
    DiscardResponse,
    ErrorResponse,
    EventRequest,
    EventResponse,
    CodexSessionRequest,
    PiSessionRequest,
    ProtocolError,
    RegisterRequest,
    RecoveryItemView,
    RegisterResponse,
    ResponseEncodingError,
    RestoreExecuteRequest,
    RestoreFallbackAction,
    RestoreFallbackConversation,
    RestoreFallbackExecuteRequest,
    RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse,
    RestoreListRequest,
    RestoreListResponse,
    RestoreOptionView,
    RestoreOptionsRequest,
    RestoreOptionsResponse,
    RestoreResultResponse,
    RestoreResultSummary,
    RestoreRetryRequest,
    OutcomeView,
    SafeExternalText,
    SnapshotRequest,
    SnapshotResponse,
    StatusRequest,
    StatusResponse,
    decode_request,
    encode_response,
)
from termrecall.recovery import (
    bound_agent_argv,
    build_attempt,
    captured_agent_tool,
    derive_attempt_id,
    reconcile,
    record_from_workspace,
    resolve_directory,
    reviewed_replay_display,
    safe_recovery_reason,
    workspace_from_record,
)
from termrecall.resume_selection import resume_catalog
from termrecall.sessions import clean_preview, normalize_activity
from termrecall.state import EngineState, apply_event, bind_codex_session, bind_pi_session, register_shell
from termrecall.store import SnapshotStore, UnsafeStatePath

_SOCKET_NAME = "service.sock"
_LOCK_NAME = "service.lock"
_READ_TIMEOUT = 1.0
_BOUND_FALLBACK_ADAPTERS = frozenset({"gnome-terminal", "kitty"})
_STALE_MESSAGE = (
    "service.sock already exists; run termrecall doctor and explicitly clean "
    "a verified stale socket"
)


class UnsafeRuntimePath(RuntimeError):
    """The runtime directory, singleton lock, or socket path is unsafe."""


class ExistingServiceSocket(UnsafeRuntimePath):
    """An existing socket must be verified before removal."""


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


_DARWIN_SOL_LOCAL = 0
_DARWIN_LOCAL_PEERPID = 0x002


def get_peer_credentials(sock: socket.socket) -> PeerCredentials:
    if sys.platform == "linux":
        raw_credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return PeerCredentials(*struct.unpack("3i", raw_credentials))
    if sys.platform == "darwin":
        import ctypes
        import ctypes.util

        raw_pid = sock.getsockopt(_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERPID, struct.calcsize("i"))
        (pid,) = struct.unpack("i", raw_pid)
        libc_path = ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib"
        libc = ctypes.CDLL(libc_path, use_errno=True)
        uid = ctypes.c_uint32()
        gid = ctypes.c_uint32()
        if libc.getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return PeerCredentials(pid, uid.value, gid.value)
    raise NotImplementedError("peer credential lookup requires Linux or macOS")


def _error(code: ErrorCode) -> ErrorResponse:
    return ErrorResponse(ProtocolError(code, ERROR_MESSAGES[code]))


def _unix_server_kwargs() -> dict[str, bool]:
    parameters = inspect.signature(asyncio.start_unix_server).parameters
    if "cleanup_socket" in parameters or (
        sys.version_info >= (3, 13)
        and any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in parameters.values()
        )
    ):
        return {"cleanup_socket": False}
    return {}


async def _start_unix_server(
    callback: Any, bound_socket: Any
) -> asyncio.AbstractServer:
    return await asyncio.start_unix_server(
        callback,
        sock=bound_socket,
        limit=MAX_MESSAGE_BYTES + 1,
        **_unix_server_kwargs(),
    )


class TermRecallServer:
    def __init__(
        self,
        socket_path: Path,
        service_uid: int,
        initial_state: EngineState,
        checkpoints: Any,
        store: SnapshotStore,
        *,
        adapter: TerminalAdapter | None = None,
        current_boot_id: str | None = None,
        home: Path | None = None,
        process_probe: Callable[[object], ProcessProbe] | None = None,
        discover_shells: Callable[[int, str], tuple[ShellRecord, ...]] | None = None,
        restore_adapter_factory: Callable[[str], TerminalAdapter] | None = None,
        fallback_executable_resolver: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.service_uid = service_uid
        self.initial_state = initial_state
        self.state = initial_state
        self.checkpoints = checkpoints
        self.store = store
        self.adapter = adapter
        self.restore_adapter_factory = restore_adapter_factory
        self._fallback_which = fallback_executable_resolver
        self.discover_shells = discover_shells
        self.current_boot_id = read_boot_id() if current_boot_id is None else current_boot_id
        self.home = Path.home() if home is None else Path(home)
        self.process_probe = process_probe or (
            lambda identity: identity_status(identity, self.current_boot_id)
        )
        self.diagnostics: list[str] = []
        self._runtime_fd: int | None = None
        self._lock_fd: int | None = None
        self._socket_fd: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._dispatch_lock = asyncio.Lock()
        self._workspace_locks: dict[str, asyncio.Lock] = {}
        self._connection_tasks: set[asyncio.Task[object]] = set()
        self._connection_writers: set[asyncio.StreamWriter] = set()
        self._created_socket_identity: tuple[int, int] | None = None
        self._closing = False
        self._closed = False

    async def start(self) -> None:
        if self._server is not None or self._runtime_fd is not None:
            raise RuntimeError("server already started")
        runtime_fd: int | None = None
        lock_fd: int | None = None
        socket_fd: int | None = None
        bound_socket: socket.socket | None = None
        created_identity: tuple[int, int] | None = None
        server: asyncio.AbstractServer | None = None
        try:
            runtime_fd = self._open_runtime_directory(self.socket_path.parent)
            lock_fd = self._open_lock(runtime_fd)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise UnsafeRuntimePath("another service instance holds service.lock") from exc

            try:
                existing = os.stat(_SOCKET_NAME, dir_fd=runtime_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISSOCK(existing.st_mode):
                    raise ExistingServiceSocket(_STALE_MESSAGE)
                raise UnsafeRuntimePath(_STALE_MESSAGE)

            o_path = getattr(os, "O_PATH", None)
            use_proc_fd = sys.platform == "linux" and o_path is not None
            anchored_path = f"/proc/self/fd/{runtime_fd}/{_SOCKET_NAME}" if use_proc_fd else str(self.socket_path)
            bound_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            bound_socket.setblocking(False)
            bound_socket.bind(anchored_path)
            created = os.stat(_SOCKET_NAME, dir_fd=runtime_fd, follow_symlinks=False)
            created_identity = (created.st_dev, created.st_ino)
            if use_proc_fd:
                socket_fd = os.open(
                    _SOCKET_NAME,
                    o_path | os.O_NOFOLLOW,
                    dir_fd=runtime_fd,
                )
                metadata = os.fstat(socket_fd)
                if (metadata.st_dev, metadata.st_ino) != created_identity:
                    raise UnsafeRuntimePath("service.sock changed during creation")
                if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != self.service_uid:
                    raise UnsafeRuntimePath("created service.sock failed safety checks")
                os.chmod(f"/proc/self/fd/{socket_fd}", 0o600)
                if stat.S_IMODE(os.fstat(socket_fd).st_mode) != 0o600:
                    raise UnsafeRuntimePath("created service.sock has unsafe permissions")
            else:
                if not stat.S_ISSOCK(created.st_mode) or created.st_uid != self.service_uid:
                    raise UnsafeRuntimePath("created service.sock failed safety checks")
                os.chmod(anchored_path, 0o600)
                socket_fd = None
                after_chmod = os.stat(_SOCKET_NAME, dir_fd=runtime_fd, follow_symlinks=False)
                if (after_chmod.st_dev, after_chmod.st_ino) != created_identity:
                    raise UnsafeRuntimePath("service.sock changed during creation")
                if stat.S_IMODE(after_chmod.st_mode) != 0o600:
                    raise UnsafeRuntimePath("created service.sock has unsafe permissions")
            current = os.stat(_SOCKET_NAME, dir_fd=runtime_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != created_identity:
                raise UnsafeRuntimePath("service.sock changed during creation")

            bound_socket.listen(socket.SOMAXCONN)
            server = await _start_unix_server(self.handle_connection, bound_socket)
            bound_socket = None

            self._runtime_fd = runtime_fd
            self._lock_fd = lock_fd
            self._socket_fd = socket_fd
            self._created_socket_identity = created_identity
            self._server = server
            self._closed = False
            runtime_fd = lock_fd = socket_fd = None
            server = None
        except BaseException:
            if server is not None:
                server.close()
                await server.wait_closed()
            if bound_socket is not None:
                bound_socket.close()
            if runtime_fd is not None and created_identity is not None:
                try:
                    metadata = os.stat(
                        _SOCKET_NAME, dir_fd=runtime_fd, follow_symlinks=False
                    )
                    if (
                        stat.S_ISSOCK(metadata.st_mode)
                        and (metadata.st_dev, metadata.st_ino) == created_identity
                    ):
                        os.unlink(_SOCKET_NAME, dir_fd=runtime_fd)
                except FileNotFoundError:
                    pass
            if socket_fd is not None:
                os.close(socket_fd)
            if lock_fd is not None:
                os.close(lock_fd)
            if runtime_fd is not None:
                os.close(runtime_fd)
            raise

    async def serve(self, stop: asyncio.Event) -> None:
        if self._server is None:
            await self.start()
        checkpoint_task: asyncio.Task[object] | None = None
        if hasattr(self.checkpoints, "run"):
            checkpoint_task = asyncio.create_task(self.checkpoints.run(stop))
        discovery_task = None
        if self.discover_shells is not None:
            discovery_task = asyncio.create_task(self._watch_existing_shells(stop))
        try:
            await stop.wait()
        finally:
            if discovery_task is not None:
                await discovery_task
            if checkpoint_task is not None:
                await checkpoint_task

    async def _watch_existing_shells(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            await self._refresh_existing_shells()
            try:
                await asyncio.wait_for(stop.wait(), timeout=3.0)
            except TimeoutError:
                pass

    async def _refresh_existing_shells(self) -> None:
        assert self.discover_shells is not None
        observed = await asyncio.to_thread(
            self.discover_shells, self.service_uid, self.current_boot_id,
        )
        async with self._dispatch_lock:
            state = self.state
            shells = {shell.shell_id: shell for shell in state.snapshot.shells}
            by_identity = {shell.identity: shell.shell_id for shell in shells.values()}
            for shell in observed:
                key = by_identity.get(shell.identity)
                if key == shell.shell_id:
                    shells[key] = shell if shell.placement else replace(shell, placement=shells[key].placement)
                elif key is not None and shell.placement is not None and shells[key].adapter == shell.adapter:
                    shells[key] = replace(shells[key], placement=shell.placement)
                elif key is None and len(shells) < MAX_ITEMS:
                    shells[shell.shell_id] = shell
            if tuple(shells.values()) != state.snapshot.shells:
                generation = state.dirty_generation + 1
                snapshot = replace(state.snapshot, generation=generation, shells=tuple(shells.values()))
                await self._accept_state(replace(state, snapshot=snapshot, dirty_generation=generation))

    async def close(self) -> None:
        if self._closed or self._closing:
            return
        self._closing = True
        try:
            serving = self._server
            if serving is not None:
                serving.close()
                self._server = None
            for writer in tuple(self._connection_writers):
                writer.close()
            writers = tuple(self._connection_writers)
            if writers:
                await asyncio.gather(
                    *(writer.wait_closed() for writer in writers),
                    return_exceptions=True,
                )
            connection_tasks = tuple(
                task for task in self._connection_tasks if task is not asyncio.current_task()
            )
            if connection_tasks:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*connection_tasks, return_exceptions=True),
                        timeout=1.0,
                    )
                except asyncio.TimeoutError:
                    for task in connection_tasks:
                        task.cancel()
                    await asyncio.gather(*connection_tasks, return_exceptions=True)
            if serving is not None:
                await serving.wait_closed()
            try:
                status = self.checkpoints.status
                if status.dirty_generation > status.durable_generation:
                    snapshot = self.state.snapshot
                    await asyncio.wait_for(
                        asyncio.to_thread(self.store.write, snapshot), timeout=2.0
                    )
            except (Exception, asyncio.CancelledError) as exc:
                self.diagnostics.append(f"shutdown snapshot flush failed: {type(exc).__name__}")
            if self._runtime_fd is not None and self._created_socket_identity is not None:
                try:
                    metadata = os.stat(_SOCKET_NAME, dir_fd=self._runtime_fd, follow_symlinks=False)
                    identity = (metadata.st_dev, metadata.st_ino)
                    if stat.S_ISSOCK(metadata.st_mode) and identity == self._created_socket_identity:
                        os.unlink(_SOCKET_NAME, dir_fd=self._runtime_fd)
                    else:
                        self.diagnostics.append("service.sock changed before shutdown cleanup")
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    self.diagnostics.append(f"service.sock cleanup failed: {type(exc).__name__}")
        finally:
            if self._socket_fd is not None:
                os.close(self._socket_fd)
                self._socket_fd = None
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
            if self._runtime_fd is not None:
                os.close(self._runtime_fd)
                self._runtime_fd = None
            self._created_socket_identity = None
            try:
                close_store = getattr(self.store, "close", None)
                if close_store is not None:
                    close_store()
            except (OSError, RuntimeError):
                pass
            self._closed = True
            self._closing = False

    async def handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        current = asyncio.current_task()
        if current is not None:
            self._connection_tasks.add(current)
        self._connection_writers.add(writer)
        try:
            peer_socket = writer.get_extra_info("socket")
            try:
                peer = None if peer_socket is None else get_peer_credentials(peer_socket)
            except OSError:
                peer = None
            if peer is None or peer.uid != self.service_uid:
                await self._write_response(writer, _error(ErrorCode.PEER_REJECTED))
                return

            persistent = isinstance(reader, asyncio.StreamReader)
            authenticated_stream = False
            while True:
                try:
                    read = (
                        reader.readline()
                        if persistent
                        else reader.readline(MAX_MESSAGE_BYTES + 1)
                    )
                    raw = (
                        await read
                        if authenticated_stream
                        else await asyncio.wait_for(read, timeout=_READ_TIMEOUT)
                    )
                    if not raw:
                        if persistent:
                            return
                        raise ValueError("request ended before newline")
                    request = decode_request(raw)
                except (asyncio.TimeoutError, ValueError):
                    await self._write_response(writer, _error(ErrorCode.INVALID_REQUEST))
                    return
                if isinstance(
                    request,
                    (RestoreExecuteRequest, RestoreFallbackExecuteRequest, RestoreRetryRequest, DiscardRequest),
                ):
                    response = await self._dispatch_workspace_operation(request)
                elif isinstance(request, RestoreOptionsRequest):
                    response = await self._restore_options(request)
                elif isinstance(request, RestoreFallbackPreviewRequest):
                    response = await asyncio.to_thread(self._restore_fallback_preview, request)
                else:
                    async with self._dispatch_lock:
                        response = await self._dispatch(
                            request, peer_pid=peer.pid if peer is not None else None
                        )
                await self._write_response(writer, response)
                if not persistent or not isinstance(request, (RegisterRequest, EventRequest)):
                    return
                if isinstance(request, RegisterRequest) and isinstance(
                    response, RegisterResponse
                ):
                    authenticated_stream = True
        except asyncio.CancelledError:
            raise
        except Exception:
            try:
                await self._write_response(writer, _error(ErrorCode.INTERNAL_ERROR))
            except (ConnectionError, OSError):
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            self._connection_writers.discard(writer)
            if current is not None:
                self._connection_tasks.discard(current)

    @staticmethod
    async def _write_response(writer: asyncio.StreamWriter, response: object) -> None:
        try:
            encoded = encode_response(response)  # type: ignore[arg-type]
            if len(encoded) > MAX_MESSAGE_BYTES:
                encoded = FALLBACK_ERROR_BYTES
        except BaseException:
            encoded = FALLBACK_ERROR_BYTES
        writer.write(encoded)
        await writer.drain()

    async def _dispatch_workspace_operation(
        self,
        request: RestoreExecuteRequest | RestoreFallbackExecuteRequest | RestoreRetryRequest | DiscardRequest,
    ) -> object:
        async with self._dispatch_lock:
            workspace_lock = self._workspace_locks.setdefault(
                request.workspace_id,
                asyncio.Lock(),
            )
        async with workspace_lock:
            if isinstance(request, RestoreFallbackExecuteRequest):
                # Keep the workspace lock through the external side effect even
                # if shutdown cancels the connection waiting for its response.
                launch = asyncio.create_task(asyncio.to_thread(self._restore_fallback_execute, request))
                try:
                    return await asyncio.shield(launch)
                except asyncio.CancelledError:
                    await launch
                    raise
            if isinstance(request, RestoreExecuteRequest):
                return await self._restore_execute(request)
            if isinstance(request, RestoreRetryRequest):
                return await self._restore_retry(request)
            return await self._discard(request)

    async def _accept_state(self, updated: EngineState) -> None:
        await self.checkpoints.mark_dirty(updated.dirty_generation)
        self.state = replace(updated, snapshot=replace(updated.snapshot, captured_at=time.time()))

    async def _dispatch(
        self, request: object, *, peer_pid: int | None = None
    ) -> object:
        if isinstance(request, RegisterRequest):
            try:
                previous = self.state.registrations.get(request.shell_id)
                if previous is not None and previous.identity != request.identity:
                    raise ValueError("shell identity changed")
                if peer_pid is not None and peer_pid != request.identity.pid:
                    if not shell_child_matches(peer_pid, request.identity, self.current_boot_id):
                        raise ValueError("unrelated bridge")
                state = self.state
                shells = tuple(
                    shell for shell in state.snapshot.shells
                    if not (shell.identity == request.identity and shell.adapter == request.adapter
                            and shell.shell_id.startswith("discovered-"))
                )
                if len(shells) != len(state.snapshot.shells):
                    state = replace(state, snapshot=replace(state.snapshot, shells=shells))
                if len(state.snapshot.shells) == MAX_ITEMS and not any(
                    shell.shell_id == request.shell_id for shell in state.snapshot.shells
                ):
                    unresolved = await asyncio.to_thread(self.store.unresolved_snapshot, state.snapshot)
                    retained = tuple(shell for shell in unresolved.shells
                                     if shell.termination is not TerminationKind.EXPLICIT_EXIT)
                    retained_ids = {shell.shell_id for shell in retained}
                    registrations = {key: value for key, value in state.registrations.items() if key in retained_ids}
                    state = replace(state, snapshot=replace(unresolved, shells=retained), registrations=registrations)
                updated, capability = register_shell(state, request)
            except OSError:
                return _error(ErrorCode.PERSISTENCE_FAILED)
            except ValueError:
                return _error(ErrorCode.INVALID_REQUEST)
            await self._accept_state(updated)
            # Tell the bridge where to resume from so a reconnect cannot replay
            # already-accepted events (finding #11).
            resume_sequence = updated.registrations[request.shell_id].last_sequence
            return RegisterResponse(capability, resume_sequence)

        if isinstance(request, PiSessionRequest):
            # On same-boot restart the foreground application may report before
            # Bash can send another event through its bridge. The saved shell
            # identity is still subject to the same live process checks.
            shell = next((shell for shell in self.state.snapshot.shells
                          if shell.shell_id == request.shell_id), None)
            if (peer_pid is None or shell is None or not shell_child_matches(
                peer_pid, shell.identity, self.current_boot_id, foreground=True
            )):
                return _error(ErrorCode.UNAUTHORIZED)
            try:
                updated = bind_pi_session(self.state, request)
            except ValueError:
                return _error(ErrorCode.SEQUENCE_REJECTED)
            if updated is not self.state:
                await self._accept_state(updated)
            return EventResponse(request.command_sequence)

        if isinstance(request, CodexSessionRequest):
            shell = next((shell for shell in self.state.snapshot.shells
                          if shell.shell_id == request.shell_id), None)
            if (peer_pid is None or shell is None or not foreground_descendant_matches(
                peer_pid, shell.identity, self.current_boot_id
            )):
                return _error(ErrorCode.UNAUTHORIZED)
            try:
                updated = bind_codex_session(self.state, request)
            except ValueError:
                return _error(ErrorCode.SEQUENCE_REJECTED)
            if updated is not self.state:
                await self._accept_state(updated)
            return EventResponse(request.command_sequence)

        if isinstance(request, EventRequest):
            try:
                updated = apply_event(self.state, request)
            except ValueError as exc:
                message = str(exc)
                if "sequence" in message:
                    return _error(ErrorCode.SEQUENCE_REJECTED)
                if "registration" in message or "authority" in message or "identity" in message:
                    return _error(ErrorCode.UNAUTHORIZED)
                return _error(ErrorCode.INVALID_REQUEST)
            await self._accept_state(updated)
            return EventResponse(request.sequence)

        if isinstance(request, StatusRequest):
            status = self.checkpoints.status
            recovery_count = 0
            try:
                recovery = self.store.load_recovery()
                if recovery is not None:
                    recovery_count = max(
                        0,
                        len(recovery.items) - len(recovery.completed_item_ids),
                    )
            except BaseException:
                recovery_count = 0
            diagnostics = tuple(
                SafeExternalText.sanitize(item)
                for item in getattr(self.store, "diagnostics", ())
            )
            last_error = (
                None
                if status.last_error is None
                else SafeExternalText.sanitize(status.last_error)
            )
            return StatusResponse(
                True,
                len(self.state.registrations),
                status.dirty_generation,
                status.durable_generation,
                status.write_active,
                status.last_error is not None,
                last_error,
                recovery_count,
                diagnostics,
            )

        if isinstance(request, SnapshotRequest):
            required_generation = self.state.dirty_generation
            status = await self.checkpoints.flush()
            if status.durable_generation < required_generation:
                return _error(ErrorCode.PERSISTENCE_FAILED)
            return SnapshotResponse(status.durable_generation)

        if isinstance(request, RestoreListRequest):
            return await self._restore_list(request)

        if isinstance(request, RestoreExecuteRequest):
            return await self._restore_execute(request)

        if isinstance(request, RestoreRetryRequest):
            return await self._restore_retry(request)

        if isinstance(request, DiscardRequest):
            return await self._discard(request)

        return _error(ErrorCode.INVALID_REQUEST)

    async def _restore_list(self, request: RestoreListRequest) -> object:
        try:
            record = await asyncio.to_thread(self.store.load_recovery)
            diagnostics: tuple[str, ...] = ()
            if record is None:
                if request.workspace_id is not None:
                    return _error(ErrorCode.WORKSPACE_MISMATCH)
                snapshot = await asyncio.to_thread(self.store.unresolved_snapshot, self.state.snapshot)
                workspace = reconcile(
                    snapshot,
                    self.current_boot_id,
                    self.process_probe,
                    self.home,
                )
                if workspace is None:
                    return RestoreListResponse(None, (), ())
                diagnostics = workspace.diagnostics
                if workspace.items:
                    candidate = record_from_workspace(workspace, snapshot)
                    await asyncio.to_thread(self.store.write_recovery, candidate)
                    record = await asyncio.to_thread(self.store.load_recovery)
                else:
                    return RestoreListResponse(None, (), tuple(SafeExternalText.sanitize(item) for item in diagnostics))
            if record is None:
                return RestoreListResponse(None, (), ())
            retry_choices = {}
            uncertain_attempts = self._uncertain_attempts(record)
            if request.workspace_id is not None:
                mismatch = self._validate_workspace(record, request.workspace_id)
                if mismatch is not None:
                    return mismatch
            if request.attempt_id is not None:
                source = next(
                    (
                        attempt
                        for attempt in record.attempts
                        if attempt.attempt_id == request.attempt_id
                    ),
                    None,
                )
                if source is None:
                    return _error(ErrorCode.ATTEMPT_MISMATCH)
                retry_choices = dict(source.resume_choices)
                included_ids = {
                    outcome.item_id
                    for outcome in source.outcomes
                    if outcome.kind in (OutcomeKind.SKIP, OutcomeKind.FAILURE, OutcomeKind.UNCERTAIN)
                    and outcome.item_id not in record.completed_item_ids
                }
                if not included_ids:
                    return _error(ErrorCode.ATTEMPT_MISMATCH)
            else:
                included_ids = {
                    item.item_id
                    for item in record.items
                    if item.item_id not in record.completed_item_ids
                }
            if not included_ids:
                return RestoreListResponse(None, (), ())
            fallback_retries = self._fallback_retry_attempts(record, included_ids)
            revision = (
                record.workspace_id, record.source_generation, record.created_at, request.attempt_id,
                sorted(included_ids), sorted(uncertain_attempts.items()), sorted(retry_choices.items()),
                sorted(fallback_retries.items()),
            )
            roster_token = hashlib.sha256(repr(revision).encode()).hexdigest()[:32]
            if request.offset and (request.roster_token != roster_token or request.offset >= len(included_ids)):
                return _error(ErrorCode.WORKSPACE_MISMATCH)
            workspace = workspace_from_record(record, self.home)
            page_items = [item for item in workspace.items if item.item_id in included_ids][request.offset:request.offset + 32]
            supports_native_argv = getattr(self._restore_adapter(record, included_ids), "supports_native_argv", False)
            views = tuple(
                replace(
                    self._recovery_view(item, self.home, supports_native_argv=supports_native_argv),
                    retry_resume_key=retry_choices.get(item.item_id, ""),
                    launch_uncertain=item.item_id in uncertain_attempts,
                    uncertain_attempt_id=uncertain_attempts.get(item.item_id),
                    fallback_retry_attempt_id=fallback_retries.get(item.item_id),
                )
                for item in page_items
            )
            safe_diagnostics = tuple(SafeExternalText.sanitize(item) for item in diagnostics)
            captured_at = normalize_activity(record.created_at)
            while True:
                next_offset = request.offset + len(views)
                more = next_offset < len(included_ids)
                response = RestoreListResponse(
                    record.workspace_id, views, safe_diagnostics,
                    next_offset if more else None, roster_token if more or request.offset else None, captured_at,
                )
                try:
                    encode_response(response)
                except ResponseEncodingError:
                    if len(views) <= 1:
                        raise
                    views = views[:len(views) // 2]
                else:
                    return response
        except (OSError, ValueError):
            return _error(ErrorCode.PERSISTENCE_FAILED)

    async def _restore_options(self, request: RestoreOptionsRequest) -> object:
        try:
            record = await asyncio.to_thread(self.store.load_recovery)
        except (OSError, ValueError):
            return _error(ErrorCode.PERSISTENCE_FAILED)
        mismatch = self._validate_workspace(record, request.workspace_id)
        if mismatch is not None:
            return mismatch
        assert record is not None
        item = next((item for item in record.items if item.item_id == request.item_id), None)
        if (item is None or item.item_id in record.completed_item_ids
                or item.shell.adapter not in SUPPORTED_ADAPTERS):
            return _error(ErrorCode.UNKNOWN_ITEM)
        tool = captured_agent_tool(item.shell.command)
        directory, directory_warning = resolve_directory(Path(item.shell.cwd), self.home)
        if not tool or directory_warning:
            return _error(ErrorCode.UNKNOWN_ITEM)

        preferred = None
        if request.attempt_id is not None:
            source = next((attempt for attempt in record.attempts if attempt.attempt_id == request.attempt_id), None)
            if source is None or not any(
                outcome.item_id == item.item_id
                and outcome.kind in (OutcomeKind.SKIP, OutcomeKind.FAILURE, OutcomeKind.UNCERTAIN)
                for outcome in source.outcomes
            ):
                return _error(ErrorCode.ATTEMPT_MISMATCH)
            preferred = dict(source.resume_choices).get(item.item_id)
            if preferred is None:
                return RestoreOptionsResponse(tool, str(directory), ())

        if shutil.which(tool) is None:
            return RestoreOptionsResponse(tool, str(directory), ())
        choices = await asyncio.to_thread(resume_catalog, tool, directory, self.home)
        if preferred is not None:
            page = [(preferred, choices[preferred])] if preferred in choices else []
            next_offset = None
        else:
            end = request.offset + RESTORE_OPTIONS_PAGE_SIZE
            page = list(choices.items())[request.offset:end]
            next_offset = end if end < len(choices) else None
        options = []
        for token, entry in page:
            text = "".join(char if char.isprintable() else " " for char in entry.title or entry.summary)
            options.append(RestoreOptionView(token, entry.session_id, clean_preview(text), entry.last_activity))
        return RestoreOptionsResponse(tool, str(directory), tuple(options), next_offset)

    def _restore_fallback_preview(
        self, request: RestoreFallbackPreviewRequest,
    ) -> RestoreFallbackPreviewResponse | ErrorResponse:
        try:
            record = self.store.read_recovery()
        except (OSError, ValueError, UnsafeStatePath):
            return _error(ErrorCode.PERSISTENCE_FAILED)
        if record is None or record.workspace_id != request.workspace_id:
            return _error(ErrorCode.WORKSPACE_MISMATCH)
        result = self._fallback_plan(record, request)
        if isinstance(result, ErrorResponse):
            return result
        error = self._verify_fallback_retry(record, request.item_id, request.retry_attempt_id)
        return error if error is not None else result[0]

    def _fallback_plan(
        self, record: RecoveryRecord, request: RestoreFallbackPreviewRequest,
    ) -> tuple[RestoreFallbackPreviewResponse, LaunchItem, str] | ErrorResponse:
        unavailable = ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE
        target = request.target_adapter
        if target not in SUPPORTED_ADAPTERS:
            return _error(unavailable)
        item = next((item for item in record.items if item.item_id == request.item_id), None)
        if item is None or item.item_id in record.completed_item_ids:
            return _error(ErrorCode.UNKNOWN_ITEM)

        shell = item.shell
        recorded = shell.adapter
        if recorded not in SUPPORTED_ADAPTERS or target == recorded:
            return _error(unavailable)
        cwd = Path(shell.cwd)
        if not cwd.is_absolute():
            return _error(unavailable)
        conversation = None
        argv = None
        try:
            # Registry names are launcher names. Do not instantiate or probe adapters.
            if self._fallback_which(recorded) is not None:
                return _error(unavailable)
            executable = self._fallback_which(target)
            if executable is None:
                return _error(ErrorCode.ADAPTER_UNAVAILABLE)
            effective_cwd, warning = resolve_directory(cwd, self.home)
            if not effective_cwd.is_absolute():
                return _error(unavailable)
            if request.action == RestoreFallbackAction.RESUME_BOUND:
                if warning or recorded not in _BOUND_FALLBACK_ADAPTERS or target not in _BOUND_FALLBACK_ADAPTERS:
                    return _error(unavailable)
                tool = captured_agent_tool(shell.command)
                binding = {"pi": shell.pi_binding, "codex": shell.codex_binding, "omp": shell.omp_binding}.get(tool)
                if binding is None:
                    return _error(unavailable)
                argv = bound_agent_argv(shell, tool, self.home, executable_resolver=self._fallback_which)
                if not argv:
                    return _error(unavailable)
                conversation = RestoreFallbackConversation(tool, binding.session_id)
            elif request.action != RestoreFallbackAction.DIRECTORY_ONLY:
                return _error(ErrorCode.INVALID_REQUEST)
        except (OSError, ValueError, RuntimeError):
            return _error(unavailable)
        preview = RestoreFallbackPreviewResponse(
            record.workspace_id, item.item_id, recorded, target, request.action, str(effective_cwd),
            FALLBACK_DIRECTORY_WARNING if warning else None, conversation, request.retry_attempt_id,
        )
        return preview, LaunchItem(item.item_id, effective_cwd, None, native_argv=argv), executable

    @staticmethod
    def _latest_item_attempt(record: RecoveryRecord, item_id: str) -> RestoreAttempt | None:
        return next((attempt for attempt in reversed(record.attempts)
                     if any(outcome.item_id == item_id for outcome in attempt.outcomes)), None)

    @staticmethod
    def _fallback_retry_attempts(record: RecoveryRecord, included_ids: set[str]) -> dict[str, str]:
        latest = {
            outcome.item_id: (attempt, outcome.kind)
            for attempt in record.attempts for outcome in attempt.outcomes
            if outcome.item_id in included_ids
        }
        return {
            item_id: attempt.attempt_id
            for item_id, (attempt, kind) in latest.items()
            if attempt.fallback and kind in (OutcomeKind.SKIP, OutcomeKind.FAILURE, OutcomeKind.UNCERTAIN)
        }

    @classmethod
    def _verify_fallback_retry(
        cls, record: RecoveryRecord, item_id: str, retry_id: str | None,
        *, confirm_uncertain: bool | None = None,
    ) -> ErrorResponse | None:
        latest = cls._latest_item_attempt(record, item_id)
        outcome = next((o for o in latest.outcomes if o.item_id == item_id), None) if latest else None
        uncertain = outcome is not None and outcome.kind is OutcomeKind.UNCERTAIN
        if retry_id is None:
            if uncertain:
                return _error(ErrorCode.CONFIRM_UNCERTAIN)
            if confirm_uncertain or any(
                attempt.fallback and item_id in attempt.selected_item_ids for attempt in record.attempts
            ):
                return _error(ErrorCode.ATTEMPT_MISMATCH)
        elif latest is None or latest.attempt_id != retry_id or outcome is None or outcome.kind not in (
            OutcomeKind.SKIP, OutcomeKind.FAILURE, OutcomeKind.UNCERTAIN,
        ):
            return _error(ErrorCode.ATTEMPT_MISMATCH)
        elif uncertain and confirm_uncertain is False:
            return _error(ErrorCode.CONFIRM_UNCERTAIN)
        return None

    def _restore_fallback_execute(self, request: RestoreFallbackExecuteRequest) -> object:
        reviewed = request.reviewed_preview
        item_id = reviewed.item_id
        selection = RestoreFallbackPreviewRequest(
            reviewed.workspace_id, item_id, reviewed.target_adapter, reviewed.action, reviewed.retry_attempt_id,
        )
        try:
            record = self.store.read_recovery()
            if record is None or record.workspace_id != reviewed.workspace_id:
                return _error(ErrorCode.WORKSPACE_MISMATCH)
            retry_error = self._verify_fallback_retry(
                record, item_id, reviewed.retry_attempt_id, confirm_uncertain=request.confirm_uncertain,
            )
            if retry_error is not None:
                return retry_error
            plan = self._fallback_plan(record, selection)
            if isinstance(plan, ErrorResponse) or plan[0] != reviewed:
                return _error(ErrorCode.FALLBACK_PREVIEW_CHANGED)
            _, launch_item, executable = plan
            attempt_id = "fallback-" + hashlib.sha256(
                repr((record.workspace_id, item_id, reviewed.retry_attempt_id)).encode("utf-8")
            ).hexdigest()
            attempt = RestoreAttempt(attempt_id, record.workspace_id, (item_id,), (item_id,), (), fallback=True)
        except (OSError, ValueError, UnsafeStatePath):
            return _error(ErrorCode.PERSISTENCE_FAILED)

        try:
            adapter = (
                self.restore_adapter_factory(reviewed.target_adapter) if self.restore_adapter_factory is not None
                else create_adapter(reviewed.target_adapter, self._fallback_which)
            )
            if not adapter.detect() or (launch_item.native_argv and not getattr(adapter, "supports_native_argv", False)):
                return _error(ErrorCode.ADAPTER_UNAVAILABLE)
            actions = tuple(adapter.plan((launch_item,)))
            expected_level = RestorationLevel.RECONSTRUCTED if launch_item.native_argv else RestorationLevel.PARTIAL
            if (
                len(actions) != 1 or tuple(actions[0].item_ids) != (item_id,)
                or not actions[0].argv or actions[0].argv[0] != executable
                or actions[0].level is not expected_level
            ):
                return _error(ErrorCode.ADAPTER_UNAVAILABLE)
        except Exception:
            return _error(ErrorCode.ADAPTER_UNAVAILABLE)

        try:
            if self._fallback_plan(record, selection) != plan:
                return _error(ErrorCode.FALLBACK_PREVIEW_CHANGED)
            self.store.begin_attempt(attempt, expected_record=record)
            if self._fallback_plan(record, selection) != plan:
                outcomes = (Outcome(item_id, OutcomeKind.SKIP, FALLBACK_CHANGED_MESSAGE),)
            else:
                try:
                    outcomes = tuple(adapter.execute(actions, attempt_id))
                    if (
                        len(outcomes) != 1 or outcomes[0].item_id != item_id
                        or not isinstance(outcomes[0].kind, OutcomeKind)
                    ):
                        raise ValueError("invalid alternate launch outcomes")
                    result = outcomes[0]
                    if reviewed.directory_warning and result.kind is OutcomeKind.SUCCESS:
                        outcomes = (Outcome(item_id, OutcomeKind.WARNING, reviewed.directory_warning),)
                    else:
                        outcomes = (Outcome(item_id, result.kind, result.message[:MAX_OUTCOME_MESSAGE_CHARS]),)
                except Exception:
                    outcomes = (Outcome(item_id, OutcomeKind.UNCERTAIN, "launch status uncertain"),)
            updated = self.store.commit_outcomes(record.workspace_id, attempt, outcomes)
            if len(updated.completed_item_ids) == len(updated.items):
                self.store.complete_or_discard(record.workspace_id, discard=False)
            return self._result(updated, attempt_id, outcomes)
        except (OSError, ValueError, UnsafeStatePath):
            return _error(ErrorCode.PERSISTENCE_FAILED)

    async def _restore_execute(self, request: RestoreExecuteRequest) -> object:
        async with self._dispatch_lock:
            try:
                record = await asyncio.to_thread(self.store.load_recovery)
            except (OSError, ValueError):
                return _error(ErrorCode.PERSISTENCE_FAILED)
            mismatch = self._validate_workspace(record, request.workspace_id)
            if mismatch is not None:
                return mismatch
            assert record is not None
            selected = tuple(request.selected_item_ids)
            known = {item.item_id for item in record.items}
            if len(selected) != len(set(selected)) or not set(selected) <= known:
                return _error(ErrorCode.UNKNOWN_ITEM)
            if not set(request.approved_item_ids) <= set(selected):
                return _error(ErrorCode.UNKNOWN_ITEM)
            if not {item_id for item_id, _ in request.resume_choices} <= set(request.approved_item_ids):
                return _error(ErrorCode.UNKNOWN_ITEM)
            if self._uncertain_attempts(record).keys() & selected:
                return _error(ErrorCode.CONFIRM_UNCERTAIN)
            effective = tuple(
                item_id
                for item_id in selected
                if item_id not in record.completed_item_ids
            )
            effective_approved = frozenset(request.approved_item_ids) & frozenset(
                effective
            )
            if not effective:
                prior = self._matching_attempt(
                    record,
                    selected,
                    tuple(request.approved_item_ids),
                    request.resume_choices,
                )
                if prior is None:
                    return _error(ErrorCode.UNKNOWN_ITEM)
                if set(record.completed_item_ids) == known:
                    try:
                        await asyncio.to_thread(
                            self.store.complete_or_discard,
                            record.workspace_id,
                            discard=False,
                        )
                    except (OSError, ValueError):
                        return _error(ErrorCode.PERSISTENCE_FAILED)
                outcomes = tuple(
                    outcome
                    for outcome in prior.outcomes
                    if outcome.item_id in set(selected)
                )
                return self._result(record, prior.attempt_id, outcomes)
        return await self._run_attempt(
            record, effective, effective_approved,
            resume_choices=tuple(choice for choice in request.resume_choices if choice[0] in effective_approved),
        )

    async def _restore_retry(self, request: RestoreRetryRequest) -> object:
        async with self._dispatch_lock:
            try:
                record = await asyncio.to_thread(self.store.load_recovery)
            except (OSError, ValueError):
                return _error(ErrorCode.PERSISTENCE_FAILED)
            mismatch = self._validate_workspace(record, request.workspace_id)
            if mismatch is not None:
                return mismatch
            assert record is not None
            source = next(
                (
                    attempt
                    for attempt in record.attempts
                    if attempt.attempt_id == request.attempt_id
                ),
                None,
            )
            if source is None or source.fallback:
                return _error(ErrorCode.ATTEMPT_MISMATCH)
            retryable = tuple(
                outcome.item_id
                for outcome in source.outcomes
                if outcome.kind in (OutcomeKind.SKIP, OutcomeKind.FAILURE, OutcomeKind.UNCERTAIN)
                and outcome.item_id not in record.completed_item_ids
            )
            if not set(request.approved_item_ids) <= set(retryable):
                return _error(ErrorCode.UNKNOWN_ITEM)
            if not {item_id for item_id, _ in request.resume_choices} <= set(request.approved_item_ids):
                return _error(ErrorCode.UNKNOWN_ITEM)
            if not retryable:
                return _error(ErrorCode.ATTEMPT_MISMATCH)
            if any(
                latest is not None and latest.fallback
                for latest in (self._latest_item_attempt(record, item_id) for item_id in retryable)
            ):
                return _error(ErrorCode.ATTEMPT_MISMATCH)
            if not request.confirm_uncertain and self._uncertain_attempts(record).keys() & retryable:
                return _error(ErrorCode.CONFIRM_UNCERTAIN)
            approved = frozenset(request.approved_item_ids)
            choices = {item_id: token for item_id, token in source.resume_choices if item_id in approved}
            choices.update(request.resume_choices)
        return await self._run_attempt(
            record,
            retryable,
            approved,
            source_attempt_id=request.attempt_id,
            resume_choices=tuple(choices.items()),
        )

    def _matching_attempt(self, record, selected, approved, resume_choices=()):
        adapter = self._restore_adapter(record, selected)
        if adapter is None:
            return None
        expected_id = derive_attempt_id(
            record.workspace_id,
            selected,
            frozenset(approved),
            adapter,
            resume_choices=resume_choices,
        )
        return next(
            (
                attempt
                for attempt in reversed(record.attempts)
                if attempt.attempt_id == expected_id
                and tuple(sorted(attempt.selected_item_ids)) == tuple(sorted(selected))
                and tuple(sorted(attempt.approved_item_ids)) == tuple(sorted(approved))
            ),
            None,
        )

    @staticmethod
    def _uncertain_attempts(record: RecoveryRecord) -> dict[str, str]:
        latest = {
            outcome.item_id: (outcome.kind, attempt.attempt_id)
            for attempt in record.attempts for outcome in attempt.outcomes
        }
        return {item_id: attempt_id for item_id, (kind, attempt_id) in latest.items() if kind is OutcomeKind.UNCERTAIN}

    def _restore_adapter(self, record, selected) -> TerminalAdapter | None:
        if self.restore_adapter_factory is None:
            return self.adapter
        chosen = set(selected)
        sources = {
            item.item_id: item.shell.adapter for item in record.items if item.item_id in chosen
        }
        adapters = {
            name: self.restore_adapter_factory(name) for name in set(sources.values())
            if name in SUPPORTED_ADAPTERS
        }
        if not adapters:
            return self.adapter
        if len(adapters) == 1:
            return next(iter(adapters.values()))
        fallback = next(iter(adapters.values()))
        return WorkspaceAdapter({key: adapters.get(name, fallback) for key, name in sources.items()})

    async def _run_attempt(self, record, selected, approved, *, source_attempt_id=None, resume_choices=()) -> object:
        adapter = self._restore_adapter(record, selected)
        if adapter is None:
            return _error(ErrorCode.ADAPTER_UNAVAILABLE)
        try:
            available = await asyncio.to_thread(adapter.detect)
        except Exception:
            return _error(ErrorCode.ADAPTER_UNAVAILABLE)
        if not available:
            return _error(ErrorCode.ADAPTER_UNAVAILABLE)
        try:
            attempt, actions = await asyncio.to_thread(
                build_attempt,
                record,
                selected,
                approved,
                adapter,
                source_attempt_id=source_attempt_id,
                home=self.home,
                resume_choices=resume_choices,
            )
            await asyncio.to_thread(self.store.begin_attempt, attempt)
            raw_outcomes = tuple(await asyncio.to_thread(adapter.execute, actions, attempt.attempt_id))
            expected = set(selected)
            outcome_ids = [outcome.item_id for outcome in raw_outcomes]
            if len(outcome_ids) != len(set(outcome_ids)) or set(outcome_ids) != expected:
                return _error(ErrorCode.INTERNAL_ERROR)
            outcomes = tuple(
                Outcome(outcome.item_id, outcome.kind, outcome.message[:MAX_OUTCOME_MESSAGE_CHARS])
                for outcome in raw_outcomes
            )
            async with self._dispatch_lock:
                updated = await asyncio.to_thread(
                    self.store.commit_outcomes,
                    record.workspace_id,
                    attempt,
                    outcomes,
                )
                if set(updated.completed_item_ids) == {
                    item.item_id for item in updated.items
                }:
                    await asyncio.to_thread(
                        self.store.complete_or_discard,
                        record.workspace_id,
                        discard=False,
                    )
                return self._result(updated, attempt.attempt_id, outcomes)
        except (OSError, ValueError):
            return _error(ErrorCode.PERSISTENCE_FAILED)
        except Exception:
            return _error(ErrorCode.INTERNAL_ERROR)

    async def _discard(self, request: DiscardRequest) -> object:
        async with self._dispatch_lock:
            try:
                record = await asyncio.to_thread(self.store.load_recovery)
            except (OSError, ValueError):
                return _error(ErrorCode.PERSISTENCE_FAILED)
            mismatch = self._validate_workspace(record, request.workspace_id)
            if mismatch is not None:
                return mismatch
            try:
                await asyncio.to_thread(
                    self.store.complete_or_discard,
                    request.workspace_id,
                    discard=True,
                )
            except (OSError, ValueError):
                return _error(ErrorCode.PERSISTENCE_FAILED)
            return DiscardResponse(request.workspace_id, True)

    @staticmethod
    def _validate_workspace(record, workspace_id: str) -> object | None:
        if record is None or record.workspace_id != workspace_id:
            return _error(ErrorCode.WORKSPACE_MISMATCH)
        return None

    @staticmethod
    def _recovery_view(item, home: Path | None = None, *, supports_native_argv: bool = False) -> RecoveryItemView:
        command = item.shell.command
        display = reviewed_replay_display(command)
        agent_tool = captured_agent_tool(command)
        native = ()
        if (supports_native_argv and item.shell.adapter in {"gnome-terminal", "kitty"}
                and not item.directory_warning):
            native = bound_agent_argv(item.shell, agent_tool, home or Path.home())
        binding = item.shell.pi_binding or item.shell.codex_binding or item.shell.omp_binding
        return RecoveryItemView(
            item.item_id,
            item.shell.shell_id,
            safe_recovery_reason(item.reason),
            item.level,
            str(item.directory),
            None if item.directory_warning is None else SafeExternalText.sanitize(item.directory_warning),
            display,
            item.replay_eligible,
            "",
            "",
            int(bool(native)),
            binding.session_id if native and binding is not None else "",
            agent_tool,
            title=item.shell.title or "",
            profile=item.shell.profile or "",
            replay_argv=tuple(item.replay_argv or ()),
        )

    @staticmethod
    def _outcome_text(outcome: Outcome) -> SafeExternalText:
        if outcome.kind is OutcomeKind.UNCERTAIN:
            return SafeExternalText.catalog("launch status uncertain")
        if outcome.kind is OutcomeKind.FAILURE:
            return SafeExternalText.catalog("terminal launch failed")
        try:
            return SafeExternalText.catalog(outcome.message)
        except ValueError:
            return SafeExternalText.sanitize(outcome.message)

    @staticmethod
    def _result(record, attempt_id: str, outcomes) -> RestoreResultResponse:
        views = tuple(
            OutcomeView(outcome.item_id, outcome.kind, TermRecallServer._outcome_text(outcome))
            for outcome in outcomes
        )
        remaining = tuple(item.item_id for item in record.items if item.item_id not in record.completed_item_ids)
        response = RestoreResultResponse(record.workspace_id, attempt_id, views, remaining)
        try:
            encode_response(response)
        except ResponseEncodingError:
            counts = Counter(outcome.kind for outcome in views)
            summary = RestoreResultSummary(
                counts[OutcomeKind.SUCCESS], counts[OutcomeKind.WARNING], counts[OutcomeKind.SKIP],
                counts[OutcomeKind.FAILURE], counts[OutcomeKind.UNCERTAIN], len(remaining),
            )
            return RestoreResultResponse(record.workspace_id, attempt_id, (), (), summary)
        return response

    @staticmethod
    def _open_runtime_directory(path: Path) -> int:
        absolute = path.absolute()
        name = absolute.name
        if not name or name in (".", ".."):
            raise UnsafeRuntimePath("runtime directory must have a final component")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            parent_fd = os.open(absolute.anchor, flags)
        except OSError as exc:
            raise UnsafeRuntimePath("unsafe runtime directory root") from exc
        try:
            parent_parts = absolute.parent.parts[1:]
            for index, component in enumerate(parent_parts):
                try:
                    next_fd = os.open(component, flags, dir_fd=parent_fd)
                except FileNotFoundError as exc:
                    if index != len(parent_parts) - 1:
                        raise UnsafeRuntimePath(
                            f"unsafe runtime directory ancestor {component}"
                        ) from exc
                    try:
                        next_fd = create_private_directory_at(parent_fd, component)
                    except OSError as create_exc:
                        raise UnsafeRuntimePath(
                            f"unsafe runtime directory ancestor {component}"
                        ) from create_exc
                except OSError as exc:
                    raise UnsafeRuntimePath(
                        f"unsafe runtime directory ancestor {component}"
                    ) from exc
                os.close(parent_fd)
                parent_fd = next_fd
            try:
                runtime_fd = create_private_directory_at(parent_fd, name)
            except FileExistsError:
                try:
                    runtime_fd = os.open(name, flags, dir_fd=parent_fd)
                except OSError as exc:
                    raise UnsafeRuntimePath("runtime path is not a safe directory") from exc
            except OSError as exc:
                raise UnsafeRuntimePath("runtime path could not be created safely") from exc
        finally:
            os.close(parent_fd)

        metadata = os.fstat(runtime_fd)
        problem: str | None = None
        if not stat.S_ISDIR(metadata.st_mode):
            problem = "type"
        elif metadata.st_uid != os.getuid():
            problem = "owner"
        elif stat.S_IMODE(metadata.st_mode) != 0o700:
            problem = "mode must be 0700"
        if problem is not None:
            os.close(runtime_fd)
            raise UnsafeRuntimePath(f"unsafe runtime directory {problem}")
        return runtime_fd

    def _open_lock(self, runtime_fd: int) -> int:
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            try:
                fd = os.open(_LOCK_NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=runtime_fd)
            except FileExistsError:
                fd = os.open(_LOCK_NAME, flags, dir_fd=runtime_fd)
            else:
                try:
                    os.fchmod(fd, 0o600)
                except BaseException:
                    os.close(fd)
                    raise
        except OSError as exc:
            raise UnsafeRuntimePath("unsafe service.lock") from exc
        try:
            metadata = os.fstat(fd)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != self.service_uid
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise UnsafeRuntimePath("unsafe service.lock type, owner, or mode")
            return fd
        except BaseException:
            os.close(fd)
            raise
