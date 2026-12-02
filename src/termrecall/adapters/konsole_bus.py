# SPDX-License-Identifier: GPL-3.0-or-later

"""Read Konsole's ordered session roster from the user's local D-Bus."""

import ast
import re
import shutil
import subprocess
import time

_MAX_ITEMS = 256
_WINDOW = re.compile(r'<node name="([1-9][0-9]{0,8})"\s*/>')


def window_sessions(pid: int, *, deadline: float) -> dict[int, tuple[int, ...]]:
    """Map window IDs to ordered terminal child PIDs."""
    executable = shutil.which("gdbus")
    if executable is None:
        return {}

    def query(*argv: str) -> str:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ""
        try:
            result = subprocess.run(
                (executable, *argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=min(remaining, 0.4), check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return result.stdout.decode("ascii", "replace") if result.returncode == 0 and len(result.stdout) <= 65_536 else ""

    def call(destination: str, path: str, method: str, *args: str) -> str:
        return query("call", "--session", "--dest", destination,
                     "--object-path", path, "--method", method, *args)

    dbus = "org.freedesktop.DBus"
    destination = f"org.kde.konsole-{pid}"
    for candidate in (destination, "org.kde.konsole"):
        owner = call(dbus, "/org/freedesktop/DBus", dbus + ".GetConnectionUnixProcessID", candidate)
        if owner.strip() == f"(uint32 {pid},)":
            destination = candidate
            break
    else:
        return {}

    xml = query("introspect", "--session", "--xml", "--dest", destination, "--object-path", "/Windows")
    result = {}
    for window in _WINDOW.findall(xml)[:_MAX_ITEMS]:
        raw = call(destination, f"/Windows/{window}", "org.kde.konsole.Window.sessionList")
        try:
            sessions, = ast.literal_eval(raw)
        except (SyntaxError, TypeError, ValueError, RecursionError):
            continue
        if (not isinstance(sessions, list) or len(sessions) > _MAX_ITEMS
                or any(not isinstance(s, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", s) for s in sessions)):
            continue
        children = []
        for session in sessions:
            raw = call(destination, f"/Sessions/{session}", "org.kde.konsole.Session.processId")
            match = re.fullmatch(r"\(([1-9][0-9]{0,8}),\)\s*", raw)
            children.append(int(match[1]) if match else 0)
        result[int(window)] = tuple(children)
    return result
