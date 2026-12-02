# SPDX-License-Identifier: GPL-3.0-or-later
"""Kitty watcher that exports only child identities and window/tab positions."""

import json
import os
import stat
import tempfile
from pathlib import Path

from kitty.fast_data_types import add_timer

_timer = None


def _start_time(pid):
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return int(raw.rsplit(b")", 1)[1].split()[19])


def _publish(boss):
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isabs(base):
        return
    runtime = Path(base) / "termrecall"
    temporary = None
    try:
        metadata = runtime.lstat()
        if metadata.st_uid != os.getuid() or not stat.S_ISDIR(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o700:
            return
        rows = []
        for window_id, manager in boss.os_window_map.items():
            for tab_index, tab in enumerate(manager):
                if tab_index >= 256:
                    break
                for pane in tab:
                    if len(rows) >= 256:
                        break
                    pid = pane.child.pid
                    if not pid:
                        continue
                    try:
                        rows.append((pid, _start_time(pid), window_id, tab_index))
                    except (OSError, ValueError, IndexError):
                        continue
        pid = os.getpid()
        target = runtime / f"kitty-layout-{pid}-{_start_time(pid)}.json"
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=runtime, prefix=".kitty-layout-",
                                         delete=False) as stream:
            temporary = stream.name
            json.dump(rows, stream, separators=(",", ":"))
        os.replace(temporary, target)
        temporary = None
    except (OSError, ValueError, IndexError):
        return
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def on_resize(boss, window, data):
    global _timer
    if _timer is None:
        _timer = add_timer(lambda _: _publish(boss), 1.0, True)
