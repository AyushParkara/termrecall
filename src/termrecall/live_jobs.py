# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux foreground job labels, never used for recovery decisions."""

from dataclasses import dataclass
import os
from pathlib import Path

from termrecall.model import ShellRecord
from termrecall.process_inventory import LinuxProcessProvider, display_process_name
from termrecall.processes import live_terminal_shells


@dataclass(frozen=True, slots=True)
class LiveTerminal:
    shell: ShellRecord
    foreground: str


def live_terminal_jobs() -> tuple[LiveTerminal, ...]:
    return foreground_jobs(live_terminal_shells(), os.getuid())


def foreground_jobs(
    shells: tuple[ShellRecord, ...], uid: int, proc_root: Path = Path('/proc'),
) -> tuple[LiveTerminal, ...]:
    provider = LinuxProcessProvider(uid, proc_root)

    def sample(pid):
        try:
            return provider.sample(pid)
        except OSError:
            return None

    def group_key(info):
        return info.session, info.tty, info.foreground

    initial = {}
    groups = {}
    shell_pids = {shell.identity.pid for shell in shells}
    for shell in shells:
        pid = shell.identity.pid
        entry = sample(pid)
        if entry is None:
            continue
        info = entry.stat
        if info.start == shell.identity.start_time and info.session == pid and info.tty and info.foreground > 0:
            initial[pid] = entry
            # In Bash's own group, background helpers may share the TTY and
            # process group. That is not evidence of a distinct foreground job.
            if info.foreground != info.group:
                groups[group_key(info)] = []

    if groups:
        try:
            for pid in provider.pids():
                if pid in shell_pids:
                    continue
                observed = sample(pid)
                if observed is None:
                    continue
                info = observed.stat
                key = group_key(info)
                if info.group == info.foreground and key in groups:
                    groups[key].append((pid, observed))
        except OSError:
            return tuple(LiveTerminal(shell, 'Unknown') for shell in shells)

    rows = []
    for shell in shells:
        pid = shell.identity.pid
        previous = initial.get(pid)
        label = 'Unknown'
        if previous is not None:
            info = previous.stat
            members = groups.get(group_key(info), ())
            stable = [(candidate, display_process_name(entry.name))
                      for candidate, entry in members if sample(candidate) == entry]
            if sample(pid) == previous:
                if stable:
                    names = list(dict.fromkeys(name for _, name in sorted(stable)))
                    label = ' + '.join(names[:5])
                    if len(names) > 5 or len(stable) != len(members):
                        label += ' + …'
                elif not members and info.foreground == info.group:
                    label = 'Shell foreground'
        rows.append(LiveTerminal(shell, label))
    return tuple(rows)
