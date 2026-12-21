# SPDX-License-Identifier: GPL-3.0-or-later
"""Drive the Bash capture hook in a real interactive shell on a pty."""
import json
import os
import pty
import select
import shutil
import tempfile
import time
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parents[1] / "src/termrecall/data/bash/termrecall.bash"


def _drain(fd: int, seconds: float) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 0.05)
        if ready:
            try:
                os.read(fd, 4096)
            except OSError:
                return


def captured_commands(lines: list[str], histcontrol: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        frames = Path(tmp, "frames")
        frames.touch()
        bridge = Path(tmp, "bridge")
        bridge.write_text(f"#!/bin/sh\ncat >> '{frames}'\n")
        bridge.chmod(0o700)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "TERM": "dumb", "PS1": "$ ",
            "GNOME_TERMINAL_SCREEN": "1", "HISTCONTROL": histcontrol, "HISTFILE": "/dev/null",
            "TERMRECALL_BRIDGE_PROGRAM": str(bridge), "TERMRECALL_NONBLOCK_PROGRAM": "true",
            "TERMRECALL_SOCKET": str(Path(tmp, "sock")),
        }
        pid, fd = pty.fork()
        if pid == 0:  # pragma: no cover - child
            os.execve(shutil.which("bash"), ["bash", "--norc", "--noprofile", "-i"], env)
        try:
            _drain(fd, 0.5)
            for line in [f"source '{HOOK}'", *lines, "exit"]:
                os.write(fd, (line + "\n").encode())
                _drain(fd, 0.4)
        finally:
            os.waitpid(pid, 0)
            os.close(fd)
        records = [json.loads(line) for line in frames.read_text().splitlines() if line.strip()]
        return [record["command"] for record in records if record.get("type") == "command_started"]


@unittest.skipUnless(shutil.which("bash") and Path("/proc/self/stat").exists(), "needs bash and /proc")
class BashHookTests(unittest.TestCase):
    def test_space_prefixed_commands_are_not_captured_with_ignorespace(self):
        commands = captured_commands(["echo one", " echo hidden-secret", "echo one", "echo two"], "ignoreboth")
        self.assertEqual(commands, ["echo one", "echo one", "echo two"])

    def test_space_prefixed_commands_are_captured_without_ignorespace(self):
        commands = captured_commands(["echo one", " echo visible"], "ignoredups")
        self.assertEqual(commands, ["echo one", "echo visible"])


if __name__ == "__main__":
    unittest.main()
