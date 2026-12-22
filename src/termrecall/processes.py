# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import json
import os
import stat
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from termrecall.adapters.konsole_bus import window_sessions

from termrecall.model import MAX_ITEMS, MAX_PATH_CHARS, ProcessIdentity, ShellRecord, TerminalPlacement
from termrecall.paths import read_boot_id

_MAX_STAT_BYTES = 65_536
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW


class ProcessInspectionError(RuntimeError):
    """Raised when process absence cannot be proven safely."""


class ProcessFilesystemError(ProcessInspectionError):
    """The process filesystem itself could not be opened."""


class ProcessStatus(StrEnum):
    ALIVE = "alive"
    DEAD = "dead"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ProcessProbe:
    status: ProcessStatus
    diagnostic: str | None = None


@dataclass(frozen=True, slots=True)
class ProcessStat:
    parent: int
    group: int
    session: int
    tty: int
    foreground: int
    start: int


def read_process_start_time(pid: int, proc_root: Path = Path("/proc")) -> int:
    return _read_process_stat(pid, proc_root).start


def _layout_rows(runtime_dir: Path, uid: int, name: str, width: int) -> list[list[int]]:
    """Read only private, bounded layout metadata from a terminal provider."""
    try:
        directory = os.open(runtime_dir, _DIRECTORY_FLAGS)
        try:
            meta = os.fstat(directory)
            if meta.st_uid != uid or stat.S_IMODE(meta.st_mode) != 0o700:
                return []
            fd = os.open(name, _FILE_FLAGS | os.O_NONBLOCK, dir_fd=directory)
            try:
                meta = os.fstat(fd)
                if not stat.S_ISREG(meta.st_mode) or meta.st_uid != uid or stat.S_IMODE(meta.st_mode) != 0o600:
                    return []
                raw = os.read(fd, 32_769)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        if len(raw) > 32_768:
            return []
        rows = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return []
    if not isinstance(rows, list) or len(rows) > MAX_ITEMS:
        return []
    if any(not isinstance(row, list) or len(row) != width
           or any(type(value) is not int or not 0 <= value < 2**63 for value in row)
           for row in rows):
        return []
    return rows


def _kitty_placements(
    runtime_dir: Path, uid: int, terminal_pid: int, terminal_start: int,
) -> dict[tuple[int, int], TerminalPlacement]:
    name = f"kitty-layout-{terminal_pid}-{terminal_start}.json"
    placements = {}
    for pid, start, window, tab in _layout_rows(runtime_dir, uid, name, 4):
        if tab >= MAX_ITEMS or (pid, start) in placements:
            return {}
        placements[pid, start] = TerminalPlacement(f"kitty-{terminal_pid}-{terminal_start}-{window}", tab)
    return placements


def _vte_placements(
    runtime_dir: Path, uid: int, adapter: str, terminal_pid: int, terminal_start: int,
) -> dict[int, TerminalPlacement]:
    name = f"{adapter}-layout-{terminal_pid}-{terminal_start}.json"
    placements = {}
    for tty, window, tab in _layout_rows(runtime_dir, uid, name, 3):
        if not tty or tab >= MAX_ITEMS or tty in placements:
            return {}
        placements[tty] = TerminalPlacement(f"{adapter}-{terminal_pid}-{terminal_start}-{window}", tab)
    return placements


def discover_terminal_shells(
    uid: int, boot_id: str, proc_root: Path = Path("/proc"),
    *, runtime_dir: Path | None = None, layout_enabled: bool = True,
    include_live_only: bool = False,
) -> tuple[ShellRecord, ...]:
    """Observe local terminal Bash processes without reading command lines or sending input."""
    shells: list[ShellRecord] = []
    placements_by_terminal: dict[tuple[int, int], dict[tuple[int, int], TerminalPlacement]] = {}
    konsole_layouts: dict[tuple[int, int], dict[int, TerminalPlacement]] = {}
    vte_layouts: dict[tuple[int, int], dict[int, TerminalPlacement]] = {}
    konsole_deadline = time.monotonic() + 1.25
    try:
        entries = sorted(proc_root.iterdir(), key=lambda path: path.name)
    except OSError:
        return ()
    for entry in entries:
        if len(shells) == MAX_ITEMS:
            break
        if not entry.name.isascii() or not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        try:
            if entry.lstat().st_uid != uid or (entry / "exe").readlink().name != "bash":
                continue
            process = _read_process_stat(pid, proc_root)
            if not process.tty or process.session != pid or process.parent <= 1:
                continue
            parent = proc_root / str(process.parent)
            if parent.lstat().st_uid != uid:
                continue
            executable = (parent / "exe").readlink().name
            adapter = "gnome-terminal" if executable == "gnome-terminal-server" else executable
            # Yakuake embeds Konsole but has no restore adapter. Never feed it
            # into background capture just because we can identify it live.
            if adapter not in {"kitty", "konsole", "gnome-terminal", "xfce4-terminal"}:
                if not (include_live_only and adapter == "yakuake"):
                    continue
            terminal_start = read_process_start_time(process.parent, proc_root)
            cwd = str((entry / "cwd").readlink())
            if not cwd.startswith("/") or not cwd.isprintable() or len(cwd) > MAX_PATH_CHARS:
                continue
            if cwd.endswith(" (deleted)") or not Path(cwd).is_dir():
                continue
            if (process != _read_process_stat(pid, proc_root)
                    or terminal_start != read_process_start_time(process.parent, proc_root)):
                continue
        except (OSError, ProcessInspectionError):
            continue
        identity = ProcessIdentity(boot_id, pid, process.start)
        placement = None
        terminal = (process.parent, terminal_start)
        if layout_enabled and adapter == "kitty" and runtime_dir is not None:
            if terminal not in placements_by_terminal:
                placements_by_terminal[terminal] = _kitty_placements(runtime_dir, uid, *terminal)
            placement = placements_by_terminal[terminal].get((pid, process.start))
        elif layout_enabled and adapter in {"gnome-terminal", "xfce4-terminal"} and runtime_dir is not None:
            if terminal not in vte_layouts:
                vte_layouts[terminal] = _vte_placements(runtime_dir, uid, adapter, *terminal)
            placement = vte_layouts[terminal].get(process.tty & 0xFFFFFFFF)
        elif layout_enabled and adapter == "konsole":
            if terminal not in konsole_layouts:
                placements = {}
                for window, children in window_sessions(process.parent, deadline=konsole_deadline).items():
                    for index, child in enumerate(children):
                        if child and child not in placements:
                            placements[child] = TerminalPlacement(f"konsole-{process.parent}-{terminal_start}-{window}", index)
                konsole_layouts[terminal] = placements
            placement = konsole_layouts[terminal].get(pid)
            try:
                if process != _read_process_stat(pid, proc_root):
                    continue
            except (OSError, ProcessInspectionError):
                continue
        shells.append(ShellRecord(
            f"discovered-{adapter}-{boot_id}-{pid}-{process.start}",
            identity, adapter, cwd, 0, None, None, placement=placement,
        ))
    return tuple(shells)


def live_terminal_shells() -> tuple[ShellRecord, ...]:
    """Scan on demand without using the service, checkpoint, or layout providers."""
    shells = discover_terminal_shells(
        os.getuid(), read_boot_id(Path("/proc/sys/kernel/random/boot_id")),
        layout_enabled=False, include_live_only=True,
    )
    return tuple(sorted(shells, key=lambda shell: (shell.adapter, shell.identity.pid)))


def shell_child_matches(
    peer_pid: int, shell: ProcessIdentity, boot_id: str, *,
    foreground: bool = False, proc_root: Path = Path("/proc"),
) -> bool:
    """Check an exec'd bridge or a direct foreground agent against live Bash."""
    if boot_id != shell.boot_id:
        return False
    try:
        child = _read_process_stat(peer_pid, proc_root)
        parent = _read_process_stat(shell.pid, proc_root)
        if child != _read_process_stat(peer_pid, proc_root):
            return False
    except (OSError, ProcessInspectionError):
        return False
    if child.parent != shell.pid or shell.start_time != parent.start:
        return False
    if not foreground:
        return True
    if not (
        child.tty != 0 and child.tty == parent.tty and child.session == parent.session
        and child.group == peer_pid == child.foreground == parent.foreground
        and parent.group != child.group
    ):
        return False
    # Bash's DEBUG trap may record only the first simple command of a pipeline.
    # Restrict exact capture to a single foreground job member parented by Bash.
    try:
        children = proc_root / str(shell.pid) / "task" / str(shell.pid) / "children"
        with children.open("rb") as stream:
            raw = stream.read(4097)
        siblings = raw.split()
        if len(raw) > 4096 or len(siblings) > 128 or str(peer_pid).encode() not in siblings:
            return False
        for token in siblings:
            pid = int(token)
            if pid != peer_pid and _read_process_stat(pid, proc_root).group == child.group:
                return False
        return parent == _read_process_stat(shell.pid, proc_root) and child == _read_process_stat(peer_pid, proc_root)
    except (OSError, ValueError, ProcessInspectionError):
        return False


_MAX_HOOK_DEPTH = 4


def foreground_descendant_matches(
    peer_pid: int, shell: ProcessIdentity, boot_id: str, *,
    proc_root: Path = Path("/proc"),
) -> bool:
    """Check a short-lived helper launched by the direct foreground agent.

    Agents such as Codex run hooks as their own child, in a fresh session. The
    helper is accepted only when a short, stable parent chain leads to the one
    job Bash is running in the foreground; that job must itself satisfy the
    exact checks ``shell_child_matches`` applies to an in-process reporter.

    Codex's shared background App Server runs hooks for every terminal in the
    environment of whichever terminal started it, so a chain through any
    ``app-server`` process cannot say which tab a thread belongs to and is
    refused.
    """
    try:
        chain = []
        pid = peer_pid
        for _ in range(_MAX_HOOK_DEPTH + 1):
            stat = _read_process_stat(pid, proc_root)
            chain.append((pid, stat))
            if stat.parent == shell.pid:
                break
            if stat.parent <= 1:
                return False
            pid = stat.parent
        else:
            return False
        if any(stat != _read_process_stat(pid, proc_root) for pid, stat in chain):
            return False
        if any(_is_app_server(pid, proc_root) for pid, _ in chain):
            return False
    except (OSError, ProcessInspectionError):
        return False
    return shell_child_matches(chain[-1][0], shell, boot_id, foreground=True, proc_root=proc_root)


def _is_app_server(pid: int, proc_root: Path) -> bool:
    """True when argv names a shared server, or cannot be read (fail closed)."""
    try:
        fd = os.open(f"{proc_root}/{pid}/cmdline", _FILE_FLAGS)
        try:
            raw = os.read(fd, 16_385)
        finally:
            os.close(fd)
    except OSError:
        return True
    if not raw or len(raw) > 16_384:
        return True
    return b"app-server" in raw.split(b"\0")[1:]


def _read_process_stat(
    pid: int, proc_root: Path = Path("/proc")
) -> ProcessStat:
    return _read_process_entry(pid, proc_root)[0]


def _read_process_entry(
    pid: int, proc_root: Path = Path("/proc"), *, uid: int | None = None,
) -> tuple[ProcessStat, str, str]:
    """Read stat, comm and process state from one directory-anchored sample."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ProcessInspectionError("process PID must be a positive integer")

    root_fd: int | None = None
    pid_fd: int | None = None
    stat_fd: int | None = None
    try:
        try:
            root_fd = os.open(proc_root, _DIRECTORY_FLAGS)
        except OSError as exc:
            raise ProcessFilesystemError("unable to open process filesystem") from exc

        try:
            pid_fd = os.open(str(pid), _DIRECTORY_FLAGS, dir_fd=root_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise FileNotFoundError(pid) from exc
            raise ProcessInspectionError("unable to open process directory") from exc

        if uid is not None and os.fstat(pid_fd).st_uid != uid:
            raise PermissionError(pid)
        try:
            stat_fd = os.open("stat", _FILE_FLAGS, dir_fd=pid_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise FileNotFoundError(pid) from exc
            raise ProcessInspectionError("unable to open process stat") from exc

        try:
            data = os.read(stat_fd, _MAX_STAT_BYTES + 1)
        except OSError as exc:
            raise ProcessInspectionError("unable to read process stat") from exc
        if len(data) > _MAX_STAT_BYTES:
            raise ProcessInspectionError("process stat is oversized")
        return _parse_process_entry(pid, data)
    finally:
        for fd in (stat_fd, pid_fd, root_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def identity_status(
    identity: ProcessIdentity,
    current_boot_id: str,
    proc_root: Path = Path("/proc"),
) -> ProcessProbe:
    if identity.boot_id != current_boot_id:
        return ProcessProbe(
            ProcessStatus.UNKNOWN,
            f"process {identity.pid} status unknown: boot ID differs",
        )

    try:
        start_time = read_process_start_time(identity.pid, proc_root)
    except FileNotFoundError:
        return ProcessProbe(
            ProcessStatus.DEAD,
            f"process {identity.pid} is dead: process path is absent",
        )
    except ProcessInspectionError:
        return ProcessProbe(
            ProcessStatus.UNKNOWN,
            f"process {identity.pid} status unknown: inspection was inconclusive",
        )

    if start_time != identity.start_time:
        return ProcessProbe(
            ProcessStatus.DEAD,
            f"process {identity.pid} is dead: start time differs",
        )
    return ProcessProbe(ProcessStatus.ALIVE)


def current_identity(
    pid: int, boot_id_path: Path, proc_root: Path
) -> ProcessIdentity:
    return ProcessIdentity(
        boot_id=read_boot_id(boot_id_path),
        pid=pid,
        start_time=read_process_start_time(pid, proc_root),
    )


def _parse_process_stat(pid: int, data: bytes) -> ProcessStat:
    return _parse_process_entry(pid, data)[0]


def _parse_process_entry(pid: int, data: bytes) -> tuple[ProcessStat, str, str]:
    close_paren = data.rfind(b")")
    if close_paren < 0:
        raise ProcessInspectionError("process stat has no command terminator")

    prefix = data[:close_paren]
    open_paren = prefix.find(b"(")
    if open_paren < 0:
        raise ProcessInspectionError("process stat has no command opener")
    try:
        stat_pid = int(prefix[:open_paren].strip())
    except ValueError as exc:
        raise ProcessInspectionError("process stat has an invalid PID") from exc
    if stat_pid != pid:
        raise ProcessInspectionError("process stat PID does not match")

    comm = data[open_paren + 1 : close_paren].decode("utf-8", errors="replace")
    try:
        suffix = data[close_paren + 1 :].decode("ascii").split()
    except UnicodeDecodeError as exc:
        raise ProcessInspectionError("process stat fields are not ASCII") from exc
    if len(suffix) <= 19:
        raise ProcessInspectionError("process stat is truncated")
    try:
        fields = [int(suffix[index]) for index in (1, 2, 3, 4, 5, 19)]
        start_time = fields[-1]
    except ValueError as exc:
        raise ProcessInspectionError("process stat has an invalid start time") from exc
    if start_time < 0:
        raise ProcessInspectionError("process stat has a negative start time")
    return ProcessStat(*fields), comm, suffix[0]
