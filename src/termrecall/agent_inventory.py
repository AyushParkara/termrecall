# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only agent inventory on Linux and macOS. Observations never authorize a restore."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
import os
from pathlib import Path
import re
import stat
import sys

from termrecall.process_inventory import LinuxProcessProvider
from termrecall.processes import ProcessStat

_AGENTS = frozenset({'pi', 'omp', 'codex', 'claude', 'opencode', 'gemini', 'copilot', 'aider'})
_MAX_EXTRA_PROCESS_NAMES = 32
_MAX_PROCESS_NAMES_CONFIG_BYTES = 4096
# Linux comm exposes at most 15 bytes. Match complete ASCII tokens.
_PROCESS_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,14}')
_TERMINALS = frozenset({'kitty', 'yakuake', 'konsole', 'gnome-terminal-server',
                        'xfce4-terminal', 'ghostty', 'alacritty', 'wezterm-gui', 'xterm'})
_DARWIN_TERMINALS = frozenset({'kitty', 'alacritty', 'wezterm-gui', 'ghostty', 'iTerm2', 'Terminal', 'xterm'})
_DARWIN_HOSTS = {
    't3code': 'T3 Code',
    'T3 Code': 'T3 Code',
    'T3 Code (Beta)': 'T3 Code',
}
# Recognizers provide ancestry evidence only; they do not prove who owns a session.
_HOST_EXECUTABLES = {
    Path('/opt/T3 Code/t3code'): 'T3 Code',
    Path('/opt/T3 Code (Beta)/t3code'): 'T3 Code',
}


class TerminalAttachment(StrEnum):
    NONE = 'no controlling TTY'
    OTHER = 'TTY attached, foreground not confirmed'
    FOREGROUND = 'TTY foreground'


@dataclass(frozen=True, slots=True)
class OriginEvidence:
    host: str | None = None
    terminal: str | None = None
    complete: bool = False

    @property
    def label(self) -> str:
        if self.host:
            return f'{self.host} ancestry; owner unverified'
        if self.terminal:
            return f'Terminal ancestry ({self.terminal}); owner unverified'
        return 'Origin unknown'


@dataclass(frozen=True, slots=True)
class AgentInstance:
    pid: int
    start_time: int
    tool: str
    origin: OriginEvidence
    attachment: TerminalAttachment


def _ancestry_key(info: ProcessStat) -> tuple[int, int]:
    return info.start, info.parent


def valid_agent_process_name(name: object) -> bool:
    return isinstance(name, str) and _PROCESS_NAME.fullmatch(name) is not None


def _agent_names(extra_process_names: Iterable[str]) -> frozenset[str]:
    if isinstance(extra_process_names, (str, bytes)):
        raise ValueError('extra agent process names must be supplied as separate values')
    extra = set()
    for index, name in enumerate(extra_process_names):
        if index >= _MAX_EXTRA_PROCESS_NAMES:
            raise ValueError(f'at most {_MAX_EXTRA_PROCESS_NAMES} extra agent process names are allowed')
        if not valid_agent_process_name(name):
            raise ValueError('agent process names must be 1–15 ASCII letters, digits, dots, underscores, or hyphens '
                             'and start with a letter or digit')
        extra.add(name)
    return _AGENTS | extra


def _configured_process_names() -> tuple[str, ...]:
    config_root = Path(os.environ.get('XDG_CONFIG_HOME', ''))
    if not config_root.is_absolute():
        config_root = Path.home() / '.config'
    path = config_root / 'termrecall' / 'agent-process-names.conf'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ()
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError(f'{path}: expected a regular file writable only by its owner, the current user')
        data = stream.read(_MAX_PROCESS_NAMES_CONFIG_BYTES + 1)
    if len(data) > _MAX_PROCESS_NAMES_CONFIG_BYTES:
        raise ValueError(f'{path}: file exceeds {_MAX_PROCESS_NAMES_CONFIG_BYTES} bytes')
    try:
        names = tuple(line for raw_line in data.decode('utf-8').split('\n')
                      if (line := raw_line.strip()) and not line.startswith('#'))
        _agent_names(names)
    except ValueError as exc:
        raise ValueError(f'{path}: use at most {_MAX_EXTRA_PROCESS_NAMES} exact ASCII process names, one per line') from exc
    return names


def linux_agent_instances(
    uid: int, proc: Path = Path('/proc'), *, extra_process_names: Iterable[str] = (),
) -> tuple[AgentInstance, ...]:
    """Find same-user processes by exact Linux comm value."""
    names = _agent_names(extra_process_names)
    provider = LinuxProcessProvider(uid, proc)

    def origin(pid: int, info: ProcessStat) -> OriginEvidence:
        ancestry = []
        current = info
        terminal = host = None
        complete = False
        seen = {pid}
        for _ in range(48):
            parent = current.parent
            if parent <= 1:
                complete = parent == 1
                break
            if parent in seen or (entry := provider.sample(parent)) is None:
                break
            seen.add(parent)
            previous = entry.stat
            if previous.start > current.start:
                break
            executable = provider.executable(parent)
            ancestry.append((parent, _ancestry_key(previous), executable))
            if executable is not None:
                if terminal is None and executable.name in _TERMINALS:
                    terminal = executable.name
                if host is None:
                    host = _HOST_EXECUTABLES.get(executable)
            current = previous
        for parent, key, executable in ancestry:
            entry = provider.sample(parent)
            if entry is None or _ancestry_key(entry.stat) != key or provider.executable(parent) != executable:
                return OriginEvidence()
        return OriginEvidence(host, terminal, complete)

    rows = []
    for pid in provider.pids():
        entry = provider.sample(pid)
        if entry is None or entry.name not in names:
            continue
        info, name = entry.stat, entry.name
        evidence = origin(pid, info)
        refreshed = provider.sample(pid)
        if refreshed is None or refreshed.name != name or _ancestry_key(refreshed.stat) != _ancestry_key(info):
            continue
        current = refreshed.stat
        attachment = TerminalAttachment.NONE
        if current.tty:
            attachment = (TerminalAttachment.FOREGROUND if current.group == current.foreground > 0
                          else TerminalAttachment.OTHER)
        rows.append(AgentInstance(pid, info.start, name, evidence, attachment))
    return tuple(sorted(rows, key=lambda row: row.pid))


def darwin_agent_instances(
    helper_path: str | Path | None = None, *, extra_process_names: Iterable[str] = (),
    timeout: float | None = None,
) -> tuple[AgentInstance, ...]:
    """Find same-user processes on macOS by exact process name from the Darwin helper.

    Ancestry uses helper-reported process names only (no executable paths or
    argv are read), so host and terminal labels remain unverified observations.
    """
    from termrecall.darwin_inventory_transport import (
        _DEFAULT_TIMEOUT, _read_boot_id, _scan_processes, resolve_darwin_helper_path,
    )

    names = _agent_names(extra_process_names)
    path = resolve_darwin_helper_path() if helper_path is None else helper_path
    effective_timeout = _DEFAULT_TIMEOUT if timeout is None else timeout
    try:
        boot_id = _read_boot_id(path, timeout=effective_timeout)
        first = {row.pid: row for row in _scan_processes(path, timeout=effective_timeout)}
        second = {row.pid: row for row in _scan_processes(path, timeout=effective_timeout)}
        if _read_boot_id(path, timeout=effective_timeout) != boot_id:
            raise OSError('boot identity changed during Darwin agent inventory')
    except RuntimeError as error:
        raise OSError(str(error)) from error

    def darwin_origin(pid: int, row: object) -> OriginEvidence:
        terminal = host = None
        complete = False
        seen = {pid}
        current = row
        for _ in range(48):
            parent = current.parent
            if parent <= 1:
                complete = parent == 1
                break
            if parent in seen:
                break
            prev_row = first.get(parent)
            curr_row = second.get(parent)
            if prev_row is None or curr_row is None:
                break
            if (prev_row.start_us, prev_row.parent, prev_row.name) != (
                curr_row.start_us, curr_row.parent, curr_row.name,
            ):
                return OriginEvidence()
            if curr_row.start_us > current.start_us:
                break
            seen.add(parent)
            if terminal is None and curr_row.name in _DARWIN_TERMINALS:
                terminal = curr_row.name
            if host is None:
                host = _DARWIN_HOSTS.get(curr_row.name)
            current = curr_row
        return OriginEvidence(host, terminal, complete)

    rows = []
    for pid in sorted(second):
        prev_row = first.get(pid)
        curr_row = second[pid]
        if prev_row is None or curr_row.name not in names:
            continue
        if (prev_row.name, prev_row.start_us, prev_row.parent, prev_row.pgid, prev_row.sid, prev_row.tty) != (
            curr_row.name, curr_row.start_us, curr_row.parent, curr_row.pgid, curr_row.sid, curr_row.tty,
        ):
            continue
        evidence = darwin_origin(pid, curr_row)
        attachment = TerminalAttachment.NONE
        if curr_row.tty is not None:
            if (prev_row.foreground_pgid is not None and prev_row.foreground_pgid == curr_row.foreground_pgid
                    and curr_row.pgid == curr_row.foreground_pgid):
                attachment = TerminalAttachment.FOREGROUND
            else:
                attachment = TerminalAttachment.OTHER
        rows.append(AgentInstance(pid, curr_row.start_us, curr_row.name, evidence, attachment))
    return tuple(rows)


def live_agent_instances(*, extra_process_names: Iterable[str] = ()) -> tuple[AgentInstance, ...]:
    if sys.platform not in {'linux', 'darwin'}:
        raise NotImplementedError('agent process inventory requires Linux or macOS')
    explicit = _agent_names(extra_process_names) - _AGENTS
    names = sorted(explicit.union(_configured_process_names()) - _AGENTS)
    if sys.platform == 'darwin':
        return darwin_agent_instances(extra_process_names=names)
    return linux_agent_instances(os.getuid(), extra_process_names=names)
