# SPDX-License-Identifier: GPL-3.0-or-later
"""Ownership classification from independent, read-only facts.

This module records what can actually be established about a process: where it
lives (namespaces and SSH ancestry), what provides its terminal (an emulator, a
desktop/IDE host, a multiplexer, or nothing), whether it is the foreground job,
and how certain each of those statements is.

It never builds a command, never launches anything, and never authorizes a
restore. Observations are not recovery actions: the only thing this module can
produce is a description of what an *independent* provider would have to verify
before anything may be reopened.

Every classification is either authoritative — every fact it depends on was
read and revalidated — or explicitly partial with a concrete reason. A matching
process name is a discovery hint, never executable identity.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
import errno
import os
from pathlib import Path, PurePosixPath
import sys

from termrecall.agent_inventory import _HOST_EXECUTABLES, _TERMINALS, _agent_names
from termrecall.process_inventory import display_process_name
from termrecall.processes import (
    ProcessFilesystemError, ProcessInspectionError, ProcessStat, _read_process_entry,
)

_MAX_ANCESTRY_DEPTH = 64
_MAX_ROWS = 4096
_MAX_EVIDENCE = 16
_MAX_EXTRA_EVIDENCE = 4
_MAX_REASON_CHARS = 320
_MAX_EVIDENCE_CHARS = 240
_MAX_LINK_CHARS = 4096
_MAX_GROUP_PIDS = 8

# A multiplexer server can outlive the terminal that last displayed it, so a
# session is never attributed to that terminal.
_MULTIPLEXER_EXECUTABLES = frozenset({'tmux', 'screen', 'zellij', 'dtach', 'abduco'})
# Reaching a process through an SSH session means the workspace is on the far
# side of a boundary; a local reopen would target a different machine.
_SSH_EXECUTABLES = frozenset({'sshd', 'ssh', 'mosh-server', 'mosh-client', 'telnetd', 'dropbear'})
# Generic launchers and interpreters: the recorded process name says nothing
# about the program that is actually running.
_WRAPPER_EXECUTABLES = frozenset({
    'bash', 'bun', 'busybox', 'dash', 'deno', 'env', 'ksh', 'nice', 'node',
    'nohup', 'perl', 'php', 'python', 'python3', 'ruby', 'setsid', 'sh',
    'timeout', 'zsh',
})
# Desktop and IDE hosts are optional providers, not a required allowlist. A
# recognized *path* is an independent fact; a bare executable name is a hint.
_HOST_EXECUTABLE_NAMES = frozenset({
    'code', 'code-insiders', 'code-server', 'cursor', 'windsurf', 'zed',
    'idea', 'pycharm', 'webstorm', 'goland', 'clion', 'rider', 'sublime_text',
    't3code',
})
_ABSENT_ERRNOS = frozenset({errno.ENOENT, errno.ESRCH})
# The kernel appends this marker when the binary was replaced or removed while
# the process kept running.
_DELETED_SUFFIX = ' (deleted)'


class ReadState(StrEnum):
    PRESENT = 'present'
    ABSENT = 'absent'
    UNREADABLE = 'unreadable'


class Boundary(StrEnum):
    SAME = 'same namespaces as the observer'
    DIFFERENT = 'different namespaces from the observer'
    UNKNOWN = 'namespace identity not established'


class IdentityBasis(StrEnum):
    EXECUTABLE_MATCHES_NAME = 'recorded name matches its executable'
    NAME_HINT_ONLY = 'process name is a discovery hint; the executable is a wrapper or interpreter'
    RENAMED = 'recorded process name does not match its executable'
    EXECUTABLE_REPLACED = 'the executable file was replaced or deleted on disk'
    UNREADABLE = 'executable path could not be read'


class OwnershipKind(StrEnum):
    STANDALONE_TERMINAL = 'standalone terminal job'
    HOSTED_PTY = 'host-provided PTY'
    MULTIPLEXER_SESSION = 'multiplexer session'
    SSH_BOUNDARY = 'SSH session boundary'
    CONTAINER_BOUNDARY = 'container or namespace boundary'
    BACKGROUND_JOB = 'background job'
    HEADLESS_WORKER = 'headless worker'
    REPARENTED = 'reparented process'
    UNKNOWN_EMULATOR = 'unrecognized PTY host'
    RECYCLED_PID = 'recycled PID'
    UNREADABLE_METADATA = 'unreadable process metadata'
    UNVERIFIED_RECORDING = 'recorded observation without live facts'


class Authority(StrEnum):
    AUTHORITATIVE = 'authoritative'
    PARTIAL = 'partial'


class ReopenOffer(StrEnum):
    NOT_OFFERED = 'no reopen offered'
    HOST_PROVIDER_ONLY = 'reopen only through the recorded host provider'
    MULTIPLEXER_PROVIDER_ONLY = 'reattach only through a verified multiplexer provider'
    PROVIDER_REFERENCE_REQUIRED = 'standalone reopen requires an independent provider reference'


class Continuity(StrEnum):
    UNKNOWN = 'no earlier instance recorded'
    NEW = 'new instance'
    SAME = 'same instance'
    RECYCLED_PID = 'PID reused by a different instance'
    DIFFERENT_BOOT = 'recorded on a different boot'


_REFERENCE_KINDS = frozenset({'workspace', 'thread', 'session'})
_COMPATIBLE_REFERENCES: Mapping[ReopenOffer, frozenset[str]] = {
    ReopenOffer.HOST_PROVIDER_ONLY: frozenset({'workspace', 'thread'}),
    ReopenOffer.MULTIPLEXER_PROVIDER_ONLY: frozenset({'session'}),
    ReopenOffer.PROVIDER_REFERENCE_REQUIRED: frozenset({'workspace', 'thread', 'session'}),
}


@dataclass(frozen=True, slots=True)
class LinkFact:
    state: ReadState
    value: str | None = None

    @property
    def present(self) -> bool:
        return self.state is ReadState.PRESENT and self.value is not None


@dataclass(frozen=True, slots=True)
class AncestorFact:
    pid: int
    start_time: int
    name: str
    executable: LinkFact


@dataclass(frozen=True, slots=True)
class ProcessFacts:
    """Independent facts about one process, recorded separately."""

    boot_id: str
    pid: int
    start_time: int
    name: str
    executable: LinkFact
    parent: int
    session: int
    tty: int
    group: int
    foreground: int
    ancestry: tuple[AncestorFact, ...]
    ancestry_complete: bool
    ancestry_note: str | None
    pid_namespace: LinkFact
    mount_namespace: LinkFact
    observer_pid_namespace: LinkFact
    observer_mount_namespace: LinkFact
    foreground_reports: int
    foreground_group_size: int
    foreground_group_pids: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class InstanceIdentity:
    """Identity of one instance. Same-named processes never share it."""

    boot_id: str
    pid: int
    start_time: int
    pid_namespace: str | None
    mount_namespace: str | None

    @property
    def label(self) -> str:
        namespace = self.pid_namespace or 'namespace unknown'
        return f'boot {self.boot_id} · PID {self.pid} · start {self.start_time} · {namespace}'


@dataclass(frozen=True, slots=True)
class Ownership:
    instance: InstanceIdentity
    name: str
    kind: OwnershipKind
    authority: Authority
    identity: IdentityBasis
    boundary: Boundary
    reopen: ReopenOffer
    reason: str
    evidence: tuple[str, ...]

    def describe(self) -> str:
        return (f'{display_process_name(self.name)} · {self.instance.label} · {self.kind} · '
                f'{self.authority} · identity: {self.identity} · {self.reopen}')


@dataclass(frozen=True, slots=True)
class ProviderReference:
    """A provider-confirmed workspace, thread, or session ID."""

    kind: str
    identifier: str

    def __post_init__(self) -> None:
        if self.kind not in _REFERENCE_KINDS:
            raise ValueError('provider reference kind must be workspace, thread, or session')
        if not isinstance(self.identifier, str) or not self.identifier or not self.identifier.isprintable():
            raise ValueError('provider reference identifier must be a non-empty printable string')
        if len(self.identifier) > 256:
            raise ValueError('provider reference identifier exceeds its length limit')


@dataclass(frozen=True, slots=True)
class ReopenPlanEntry:
    instance: InstanceIdentity
    offer: ReopenOffer
    reference: ProviderReference | None
    reason: str


def _bounded(text: str, limit: int = _MAX_EVIDENCE_CHARS) -> str:
    printable = ''.join(char if char.isprintable() else '?' for char in text[:limit])
    return printable.strip() or '?'


def _basename(value: str | None) -> str | None:
    if value is None:
        return None
    if value.endswith(_DELETED_SUFFIX):
        value = value[: -len(_DELETED_SUFFIX)]
    name = PurePosixPath(value).name
    return name or None


def _read_link(root_fd: int, relative: str) -> LinkFact:
    try:
        value = os.readlink(relative, dir_fd=root_fd)
    except (FileNotFoundError, ProcessLookupError):
        return LinkFact(ReadState.ABSENT)
    except OSError:
        return LinkFact(ReadState.UNREADABLE)
    if not isinstance(value, str) or not value or len(value) > _MAX_LINK_CHARS:
        return LinkFact(ReadState.UNREADABLE)
    return LinkFact(ReadState.PRESENT, value)


def _sample(proc: Path, pid: int, uid: int) -> tuple[ProcessStat, str] | ReadState:
    """Sample one process, keeping absence apart from unreadable metadata."""
    try:
        stat, name, state = _read_process_entry(pid, proc, uid=uid)
    except FileNotFoundError:
        return ReadState.ABSENT
    except PermissionError:
        # A different user's process is outside this inventory's scope.
        return ReadState.ABSENT
    except ProcessFilesystemError:
        raise
    except ProcessInspectionError as error:
        cause = error.__cause__
        if isinstance(cause, OSError) and cause.errno in _ABSENT_ERRNOS:
            return ReadState.ABSENT
        return ReadState.UNREADABLE
    except OSError as error:
        return ReadState.ABSENT if error.errno in _ABSENT_ERRNOS else ReadState.UNREADABLE
    if state in {'Z', 'X', 'x'}:
        return ReadState.ABSENT
    return stat, name


def _same_sample(first: tuple[ProcessStat, str], second: tuple[ProcessStat, str] | ReadState) -> bool:
    return isinstance(second, tuple) and first[0] == second[0] and first[1] == second[1]


def collect_linux_facts(
    uid: int, proc: Path = Path('/proc'), *, boot_id: str, names: Iterable[str] | None = None,
) -> tuple[ProcessFacts, ...]:
    """Read independent facts for same-user processes matching ``names``.

    Every recorded fact is revalidated before it is returned. A row whose own
    identity changed between passes is dropped rather than reported, and an
    ancestor whose identity changed discards the ancestry evidence instead of
    attributing it to a recycled PID.
    """
    from termrecall.process_inventory import LinuxProcessProvider

    wanted = _agent_names(()) if names is None else frozenset(names)
    pids = LinuxProcessProvider(uid, proc).pids()
    root_fd = os.open(proc, os.O_RDONLY | os.O_DIRECTORY)
    try:
        samples: dict[int, tuple[ProcessStat, str]] = {}
        unreadable: set[int] = set()
        for pid in pids:
            sample = _sample(proc, pid, uid)
            if isinstance(sample, tuple):
                samples[pid] = sample
            elif sample is ReadState.UNREADABLE:
                unreadable.add(pid)

        reports: dict[tuple[int, int], set[int]] = {}
        groups: dict[tuple[int, int, int], list[int]] = {}
        for pid, (stat, _) in samples.items():
            if stat.session > 0 and stat.tty != 0:
                reports.setdefault((stat.session, stat.tty), set()).add(stat.foreground)
                groups.setdefault((stat.session, stat.tty, stat.group), []).append(pid)

        observer_pid = _read_link(root_fd, 'self/ns/pid')
        observer_mount = _read_link(root_fd, 'self/ns/mnt')

        rows: list[ProcessFacts] = []
        for pid in sorted(samples):
            stat, name = samples[pid]
            if name not in wanted:
                continue
            if len(rows) >= _MAX_ROWS:
                raise ValueError('ownership observation exceeded its row limit')
            refreshed = _sample(proc, pid, uid)
            if not _same_sample((stat, name), refreshed):
                # The PID now belongs to a different process: never report it
                # under the identity that was sampled a moment ago.
                continue

            ancestry: list[AncestorFact] = []
            complete = False
            note: str | None = None
            current = stat
            seen = {pid}
            for _ in range(_MAX_ANCESTRY_DEPTH):
                parent = current.parent
                if parent <= 1:
                    complete = parent == 1
                    if parent != 1:
                        note = 'recorded parent is not a process; ancestry cannot be established'
                    break
                if parent in seen:
                    note = 'recorded ancestry contains a cycle'
                    break
                if parent not in samples:
                    note = (f'recorded parent PID {parent} metadata is unreadable' if parent in unreadable
                            else f'recorded parent PID {parent} is no longer visible; ancestry is lost')
                    break
                parent_stat, parent_name = samples[parent]
                if parent_stat.start > current.start:
                    note = (f'recorded parent PID {parent} started after this process; '
                            'that PID was recycled')
                    break
                seen.add(parent)
                ancestry.append(AncestorFact(parent, parent_stat.start, parent_name,
                                             _read_link(root_fd, f'{parent}/exe')))
                current = parent_stat
            else:
                note = 'recorded ancestry exceeded its depth limit'

            if ancestry:
                stable = []
                for ancestor in ancestry:
                    if not _same_sample(samples[ancestor.pid], _sample(proc, ancestor.pid, uid)):
                        note = (f'ancestor PID {ancestor.pid} changed identity between passes; '
                                'ancestry evidence discarded')
                        stable = []
                        break
                    stable.append(ancestor)
                ancestry = stable

            key = (stat.session, stat.tty)
            members = groups.get((stat.session, stat.tty, stat.foreground), [])
            rows.append(ProcessFacts(
                boot_id=boot_id,
                pid=pid,
                start_time=stat.start,
                name=name,
                executable=_read_link(root_fd, f'{pid}/exe'),
                parent=stat.parent,
                session=stat.session,
                tty=stat.tty,
                group=stat.group,
                foreground=stat.foreground,
                ancestry=tuple(ancestry),
                ancestry_complete=complete,
                ancestry_note=note,
                pid_namespace=_read_link(root_fd, f'{pid}/ns/pid'),
                mount_namespace=_read_link(root_fd, f'{pid}/ns/mnt'),
                observer_pid_namespace=observer_pid,
                observer_mount_namespace=observer_mount,
                foreground_reports=len(reports.get(key, ())),
                foreground_group_size=len(members),
                foreground_group_pids=tuple(sorted(members)[:_MAX_GROUP_PIDS]),
            ))
        return tuple(rows)
    finally:
        os.close(root_fd)


def instance_identity(facts: ProcessFacts) -> InstanceIdentity:
    return InstanceIdentity(
        facts.boot_id,
        facts.pid,
        facts.start_time,
        facts.pid_namespace.value if facts.pid_namespace.present else None,
        facts.mount_namespace.value if facts.mount_namespace.present else None,
    )


def _boundary(facts: ProcessFacts) -> Boundary:
    row = (facts.pid_namespace, facts.mount_namespace)
    observer = (facts.observer_pid_namespace, facts.observer_mount_namespace)
    if not all(fact.present for fact in (*row, *observer)):
        return Boundary.UNKNOWN
    if row != observer:
        return Boundary.DIFFERENT
    return Boundary.SAME


def _identity_basis(facts: ProcessFacts) -> IdentityBasis:
    if not facts.executable.present:
        return IdentityBasis.UNREADABLE
    if facts.executable.value.endswith(_DELETED_SUFFIX):
        return IdentityBasis.EXECUTABLE_REPLACED
    executable = _basename(facts.executable.value)
    if executable == facts.name:
        return IdentityBasis.EXECUTABLE_MATCHES_NAME
    if executable in _WRAPPER_EXECUTABLES:
        return IdentityBasis.NAME_HINT_ONLY
    return IdentityBasis.RENAMED


def _ancestor_executable(ancestor: AncestorFact) -> str | None:
    return _basename(ancestor.executable.value) if ancestor.executable.present else None


def _host_evidence(facts: ProcessFacts) -> tuple[str | None, bool]:
    """Return (host label, path-matched) for a recognized host in the ancestry."""
    for ancestor in facts.ancestry:
        if not ancestor.executable.present:
            continue
        label = _HOST_EXECUTABLES.get(Path(ancestor.executable.value))
        if label is not None:
            return label, True
        name = _basename(ancestor.executable.value)
        if name in _HOST_EXECUTABLE_NAMES:
            return name, False
    return None, False


def _first_ancestor_named(facts: ProcessFacts, names: frozenset[str]) -> AncestorFact | None:
    for ancestor in facts.ancestry:
        if _ancestor_executable(ancestor) in names:
            return ancestor
    return None


def _terminal_label(facts: ProcessFacts) -> str | None:
    for ancestor in facts.ancestry:
        if _ancestor_executable(ancestor) in _TERMINALS:
            return _ancestor_executable(ancestor)
    return None


def _evidence(facts: ProcessFacts, boundary: Boundary, identity: IdentityBasis) -> tuple[str, ...]:
    lines = [
        f'boot {facts.boot_id}',
        f'PID {facts.pid} started at tick {facts.start_time}',
        f'recorded process name: {display_process_name(facts.name)} (a discovery hint)',
        f'executable: {facts.executable.value if facts.executable.present else facts.executable.state}',
        f'identity basis: {identity}',
        *(['the executable file was replaced or deleted on disk']
          if facts.executable.present and facts.executable.value.endswith(_DELETED_SUFFIX) else []),
        f'namespaces: {boundary}',
        f'controlling TTY: {facts.tty if facts.tty else "none"}',
        f'session {facts.session} · process group {facts.group} · foreground group {facts.foreground}',
    ]
    if facts.tty:
        lines.append(
            f'foreground reports for this TTY: {facts.foreground_reports} · '
            f'observed members of group {facts.foreground}: {facts.foreground_group_size}'
        )
    if facts.ancestry:
        chain = ', '.join(
            f'{display_process_name(ancestor.name)} (PID {ancestor.pid})' for ancestor in facts.ancestry[:6]
        )
        lines.append(f'ancestry: {chain}')
    else:
        lines.append('ancestry: none recorded')
    if facts.ancestry_complete:
        lines.append('ancestry reached the init process')
    if facts.ancestry_note:
        lines.append(f'ancestry note: {facts.ancestry_note}')
    return [_bounded(line) for line in lines[:_MAX_EVIDENCE]]


def classify(facts: ProcessFacts, *, continuity: Continuity = Continuity.UNKNOWN) -> Ownership:
    """Classify one instance from its facts. Never guesses an owner."""
    boundary = _boundary(facts)
    identity = _identity_basis(facts)
    instance = instance_identity(facts)
    evidence = _evidence(facts, boundary, identity)

    def add(line: str) -> None:
        if len(evidence) < _MAX_EVIDENCE + _MAX_EXTRA_EVIDENCE:
            evidence.append(_bounded(line))

    facts_complete = (
        boundary is not Boundary.UNKNOWN
        and facts.executable.present
        and all(ancestor.executable.present for ancestor in facts.ancestry)
        and facts.ancestry_note is None
    )
    foreground_confirmed = (
        facts.tty != 0 and facts.group == facts.foreground > 0 and facts.foreground_reports == 1
    )

    def result(kind: OwnershipKind, reason: str, reopen: ReopenOffer, *, authoritative: bool) -> Ownership:
        if identity is not IdentityBasis.EXECUTABLE_MATCHES_NAME:
            # A matching process name is a discovery hint, not executable
            # identity, so the row cannot claim authoritative ownership.
            authoritative = False
            reason = f'{reason}; {identity}'
        if continuity is Continuity.RECYCLED_PID:
            authoritative = False
        return Ownership(
            instance,
            facts.name,
            kind,
            Authority.AUTHORITATIVE if authoritative else Authority.PARTIAL,
            identity,
            boundary,
            reopen,
            _bounded(reason, _MAX_REASON_CHARS),
            tuple(evidence),
        )

    if continuity is Continuity.RECYCLED_PID:
        add('an earlier observation recorded a different start time for this PID; '
            'that instance identity is not inherited')
        return result(
            OwnershipKind.RECYCLED_PID,
            'this PID previously belonged to a different instance; identity is not inherited',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    if boundary is Boundary.DIFFERENT:
        return result(
            OwnershipKind.CONTAINER_BOUNDARY,
            'the process is in different PID or mount namespaces from the observer; '
            'it is on the far side of a container boundary and is never merged with a '
            'same-named local process',
            ReopenOffer.NOT_OFFERED,
            authoritative=facts_complete,
        )

    if boundary is Boundary.UNKNOWN:
        return result(
            OwnershipKind.UNREADABLE_METADATA,
            'namespace identity could not be established for the process or the observer',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    if not facts.executable.present:
        detail = ('could not be read' if facts.executable.state is ReadState.UNREADABLE
                  else 'is not available')
        return result(
            OwnershipKind.UNREADABLE_METADATA,
            f'the executable path for this process {detail}',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    if any(not ancestor.executable.present for ancestor in facts.ancestry):
        return result(
            OwnershipKind.UNREADABLE_METADATA,
            'an ancestor executable could not be read, so no host, terminal, or multiplexer '
            'claim can be made from this ancestry',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    ssh = _first_ancestor_named(facts, _SSH_EXECUTABLES)
    if ssh is not None:
        add(f'SSH boundary recorded in ancestry: PID {ssh.pid}')
        return result(
            OwnershipKind.SSH_BOUNDARY,
            'the process was reached through an SSH session; a local reopen would target a '
            'different machine and this row is never merged with a same-named local process',
            ReopenOffer.NOT_OFFERED,
            authoritative=facts_complete and facts.ancestry_complete,
        )

    multiplexer = _first_ancestor_named(facts, _MULTIPLEXER_EXECUTABLES)
    if multiplexer is not None:
        terminal = _terminal_label(facts)
        add(f'multiplexer in ancestry: PID {multiplexer.pid}')
        if terminal is not None:
            add(f'a terminal in the same ancestry ({terminal}) displayed it; '
                'the session stays separate from that terminal')
        return result(
            OwnershipKind.MULTIPLEXER_SESSION,
            'the session belongs to a multiplexer that can outlive its client; it is kept '
            'separate from the terminal that last displayed it and its session identity is '
            'not provider-verified here',
            ReopenOffer.MULTIPLEXER_PROVIDER_ONLY,
            authoritative=False,
        )

    host, path_matched = _host_evidence(facts)
    if host is not None:
        add(f'host evidence: {host} ({"executable path" if path_matched else "executable name"})')
        add(f'TTY status: {facts.tty if facts.tty else "no controlling TTY"}')
        return result(
            OwnershipKind.HOSTED_PTY,
            f'a {host} host provides this PTY; it is not a standalone terminal agent and no '
            'standalone reopen is offered',
            ReopenOffer.HOST_PROVIDER_ONLY,
            authoritative=path_matched and facts_complete and facts.ancestry_complete,
        )

    if facts.parent <= 1 or facts.ancestry_note is not None:
        return result(
            OwnershipKind.REPARENTED,
            facts.ancestry_note or 'the original parent is gone, so no identifiable ancestry remains',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    if not facts.tty:
        return result(
            OwnershipKind.HEADLESS_WORKER,
            'the process has no controlling TTY, so it is not attached to any terminal tab',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    if not foreground_confirmed:
        return result(
            OwnershipKind.BACKGROUND_JOB,
            f'process group {facts.group} is not the confirmed foreground group '
            f'{facts.foreground} of this TTY; it may be a background job or one member of a '
            'pipeline and is not the tab foreground',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    terminal = _terminal_label(facts)
    if terminal is None or not facts.ancestry_complete:
        return result(
            OwnershipKind.UNKNOWN_EMULATOR,
            'a foreground TTY is attached but no recognized terminal or host appears in a '
            'complete ancestry; the PTY provider is unknown and is never reclassified as a '
            'standalone terminal',
            ReopenOffer.NOT_OFFERED,
            authoritative=False,
        )

    add(f'terminal in ancestry: {terminal}')
    if facts.foreground_group_size > 1:
        members = ', '.join(str(pid) for pid in facts.foreground_group_pids)
        add(f'foreground group {facts.foreground} has {facts.foreground_group_size} '
            f'observed members (pipeline or job); each stays a separate instance: PIDs {members}')
    return result(
        OwnershipKind.STANDALONE_TERMINAL,
        f'a {terminal} terminal in a complete ancestry owns this foreground job; an observation '
        'still cannot authorize a launch, so an independent provider reference is required',
        ReopenOffer.PROVIDER_REFERENCE_REQUIRED,
        authoritative=facts_complete and facts.ancestry_complete,
    )


def continuity_for(
    pid: int, start_time: int, previous_starts: Mapping[int, int], *,
    previous_boot_id: str, current_boot_id: str,
) -> Continuity:
    """Decide whether a PID still denotes the instance an earlier scan recorded."""
    if previous_boot_id != current_boot_id:
        return Continuity.DIFFERENT_BOOT
    recorded = previous_starts.get(pid)
    if recorded is None:
        return Continuity.NEW
    return Continuity.SAME if recorded == start_time else Continuity.RECYCLED_PID


def previous_instance_starts(rows: Iterable[object]) -> dict[int, int]:
    """Index saved rows by PID and start time. Unusable rows are ignored."""
    starts: dict[int, int] = {}
    for row in rows:
        pid = getattr(row, 'pid', None)
        start_time = getattr(row, 'start_time', None)
        if type(pid) is int and pid > 0 and type(start_time) is int and start_time >= 0:
            starts.setdefault(pid, start_time)
    return starts


def classify_recorded(
    row: object, *, recorded_boot_id: str | None, current_boot_id: str | None,
) -> Ownership:
    """Classify a saved row that has no live ancestry, namespace, or TTY facts.

    A recorded observation is never authoritative: it is not live, its ancestry
    was never stored, and its origin label was recorded as unverified.
    """
    pid = getattr(row, 'pid', 0)
    start_time = getattr(row, 'start_time', 0)
    name = getattr(row, 'tool', '?')
    origin = getattr(row, 'origin', None)
    attachment = getattr(row, 'attachment', None)
    host = getattr(origin, 'host', None)
    instance = InstanceIdentity(recorded_boot_id or 'unknown', pid, start_time, None, None)
    evidence = [
        f'recorded boot {recorded_boot_id or "unknown"} (current boot {current_boot_id or "unknown"})',
        f'PID {pid} started at tick {start_time}',
        f'recorded process name: {display_process_name(name)} (a discovery hint)',
        f'recorded origin: {getattr(origin, "label", "not recorded")}',
        f'recorded attachment: {attachment if attachment is not None else "not recorded"}',
        'ancestry, namespace, and foreground facts were not recorded in this observation',
    ]
    if current_boot_id is None:
        kind = OwnershipKind.UNVERIFIED_RECORDING
        reason = ('the current boot identity could not be read, so this recording cannot be '
                  'compared with a live boot')
    elif recorded_boot_id != current_boot_id:
        kind = OwnershipKind.UNVERIFIED_RECORDING
        reason = ('the observation was recorded on a different boot; it is not live and cannot '
                  'establish ownership')
    elif host is not None:
        kind = OwnershipKind.HOSTED_PTY
        reason = (f'a {host} host was recorded for this PTY; it is not a standalone terminal '
                  'agent and no standalone reopen is offered')
    elif attachment is not None and str(attachment).startswith('no controlling TTY'):
        kind = OwnershipKind.HEADLESS_WORKER
        reason = 'the observation recorded no controlling TTY and no ancestry evidence'
    else:
        kind = OwnershipKind.UNVERIFIED_RECORDING
        reason = ('the observation recorded an unverified origin; ownership cannot be '
                  'established from a saved row')
    return Ownership(
        instance,
        name,
        kind,
        Authority.PARTIAL,
        IdentityBasis.NAME_HINT_ONLY,
        Boundary.UNKNOWN,
        ReopenOffer.NOT_OFFERED,
        _bounded(reason),
        tuple(_bounded(line) for line in evidence[:_MAX_EVIDENCE]),
    )


def live_ownership(
    *, extra_process_names: Iterable[str] = (), uid: int | None = None,
    proc: Path = Path('/proc'), boot_id: str | None = None,
) -> tuple[Ownership, ...]:
    """Scan and classify live instances. Read-only; authorizes nothing."""
    if sys.platform != 'linux':
        raise NotImplementedError('ownership classification requires Linux process facts')
    from termrecall.paths import read_boot_id

    effective_uid = os.getuid() if uid is None else uid
    effective_boot = read_boot_id() if boot_id is None else boot_id
    names = _agent_names(extra_process_names)
    return tuple(classify(facts) for facts in collect_linux_facts(
        effective_uid, proc, boot_id=effective_boot, names=names,
    ))


def plan_reopen(
    rows: Sequence[Ownership], references: Mapping[InstanceIdentity, ProviderReference] | None = None,
    *, unverified: Mapping[InstanceIdentity, ProviderReference] | None = None,
) -> tuple[ReopenPlanEntry, ...]:
    """Describe what an independent provider would still have to verify.

    The plan is a pure function of its inputs: repeating it, or repeating the
    same observation, never adds an instance. An observation alone can never
    produce a reference, an unverified reference is reported as unverifiable
    rather than replaced by another conversation, and a boundary row never
    accepts one.
    """
    verified = references or {}
    unverifiable = unverified or {}
    entries: dict[InstanceIdentity, ReopenPlanEntry] = {}
    seen: dict[InstanceIdentity, tuple[ReopenOffer, str]] = {}
    conflicts: set[InstanceIdentity] = set()
    for row in rows:
        if row.instance in conflicts:
            continue
        signature = (row.reopen, row.reason)
        previous = seen.get(row.instance)
        if previous is not None:
            if previous != signature:
                # Two observations disagree about one instance: offer nothing
                # rather than pick one of them.
                conflicts.add(row.instance)
                entries[row.instance] = ReopenPlanEntry(
                    row.instance, ReopenOffer.NOT_OFFERED, None,
                    'conflicting observations were recorded for this instance; nothing is offered',
                )
            continue
        seen[row.instance] = signature
        reference = verified.get(row.instance)
        missing = unverifiable.get(row.instance)
        if row.reopen is ReopenOffer.NOT_OFFERED:
            entries[row.instance] = ReopenPlanEntry(row.instance, row.reopen, None, row.reason)
        elif missing is not None:
            entries[row.instance] = ReopenPlanEntry(
                row.instance, ReopenOffer.NOT_OFFERED, None,
                f'the {missing.kind} reference {missing.identifier} could not be verified; '
                'no fallback to a different conversation',
            )
        elif reference is None:
            entries[row.instance] = ReopenPlanEntry(
                row.instance, ReopenOffer.NOT_OFFERED, None,
                'no provider-confirmed workspace, thread, or session ID exists for this instance',
            )
        elif reference.kind not in _COMPATIBLE_REFERENCES[row.reopen]:
            entries[row.instance] = ReopenPlanEntry(
                row.instance, ReopenOffer.NOT_OFFERED, None,
                f'a verified {reference.kind} reference cannot reopen this {row.kind}',
            )
        else:
            entries[row.instance] = ReopenPlanEntry(
                row.instance, row.reopen, reference,
                f'provider-confirmed {reference.kind} reference recorded; {row.reopen}',
            )
    return tuple(entries.values())
