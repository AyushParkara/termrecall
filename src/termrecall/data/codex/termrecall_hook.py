# SPDX-License-Identifier: GPL-3.0-or-later
"""Codex SessionStart hook: tell the TermRecall service which thread this tab is in.

It reads only Codex's hook payload, never writes to stdout and never fails Codex.
"""
import json
import os
import re
import socket
import sys
import time

_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SOURCES = {"startup", "resume", "fork", "clear"}


def _report(path, frame):
    deadline = time.monotonic() + 0.15
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(0.15)
            sock.connect(path)
            sock.sendall(json.dumps(frame).encode() + b"\n")
            received = b""
            while b"\n" not in received and len(received) <= 1024 and time.monotonic() < deadline:
                chunk = sock.recv(1024)
                if not chunk:
                    return False
                received += chunk
        ack = json.loads(received.split(b"\n")[0])
        return ack.get("ok") is True and ack.get("response") == "event" and ack.get("sequence") == frame["command_sequence"]
    except (OSError, ValueError, AttributeError):
        return False


def main(stdin, env, stdout):
    shell = env.get("TERMRECALL_SHELL_ID")
    active = env.get("TERMRECALL_ACTIVE_COMMAND", "")
    runtime = env.get("XDG_RUNTIME_DIR")
    path = env.get("TERMRECALL_SOCKET") or (runtime and os.path.join(runtime, "termrecall/service.sock"))
    if not shell or not re.fullmatch(r"[0-9]{1,15}", active) or int(active) < 1 or not path:
        return 0
    try:
        raw = stdin.read(65_537)
        if len(raw) > 65_536:
            return 0
        event = json.loads(raw)
        if (not isinstance(event, dict) or event.get("hook_event_name") != "SessionStart"
                or event.get("source") not in _SOURCES):
            return 0
        thread, transcript = event.get("session_id"), event.get("transcript_path")
        if not isinstance(thread, str) or not _ID.fullmatch(thread):
            return 0
        if transcript is not None and (not isinstance(transcript, str) or not os.path.isabs(transcript)):
            return 0
    except ValueError:
        return 0
    frame = {
        "schema_version": 1, "operation": "codex_session", "shell_id": shell, "command_sequence": int(active),
        "binding": None if transcript is None else {"session_id": thread, "session_file": transcript},
    }
    # The Bash bridge can still be delivering its pre-exec event at startup.
    for backoff in (0, 0.04, 0.12):
        time.sleep(backoff)
        if _report(path, frame):
            break
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.stdin, os.environ, sys.stdout))
