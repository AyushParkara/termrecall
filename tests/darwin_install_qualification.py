# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed macOS LaunchAgent and native shell startup acceptance."""

from __future__ import annotations

import errno
import json
import os
import plistlib
import pty
import select
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from termrecall.paths import read_boot_id


def _run(*argv: str, env: dict[str, str] | None = None, check: bool = True):
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=15, check=check)


def _shell(argv: tuple[str, ...], home: Path, env: dict[str, str]) -> str:
    pid, terminal = pty.fork()
    if pid == 0:
        os.chdir(home)
        os.execve(argv[0], argv, env)
    output = bytearray()
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if not select.select([terminal], [], [], 0.2)[0]:
                continue
            try:
                block = os.read(terminal, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not block:
                break
            output.extend(block)
        else:
            os.kill(pid, 9)
            raise RuntimeError("native shell did not finish")
    finally:
        os.close(terminal)
        _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        raise RuntimeError(f"native shell {argv[0]} reported an error")
    return output.decode(errors="replace")


def _qualify_shells(executable: str, home: Path, env: dict[str, str]) -> None:
    bash_rc = home / ".bash_profile"
    zsh_rc = Path(env["ZDOTDIR"]) / ".zshrc"
    for rc, marker in ((bash_rc, "baseline-bash"), (zsh_rc, "baseline-zsh")):
        rc.write_text(f"printf '%s\\n' {marker}\n")
        rc.chmod(0o600)
    baseline = {rc: rc.read_bytes() for rc in (bash_rc, zsh_rc)}
    _run(executable, "setup", "--bash-hook", "enable", "--zsh", "enable", "--dry-run", env=env)
    assert {rc: rc.read_bytes() for rc in baseline} == baseline
    _run(executable, "setup", "--bash-hook", "enable", "--zsh", "enable", env=env)
    for argv, rc, marker in (
        (("/bin/bash", "--login", "-i", "-x", "-c"), bash_rc, "baseline-bash"),
        (("/bin/zsh", "-i", "-x", "-c"), zsh_rc, "baseline-zsh"),
    ):
        output = _shell((*argv, "test -t 0 && printf '%s\\n' shell-pty-ready"), home, env)
        hook_name = "bash-integration.bash" if rc == bash_rc else "zsh-integration.zsh"
        assert marker in output and "shell-pty-ready" in output and hook_name in output, argv[0]
    _run(executable, "setup", "--bash-hook", "disable", "--zsh", "disable", env=env)
    assert {rc: rc.read_bytes() for rc in baseline} == baseline
    print("Installed Bash login and Zsh hooks sourced in native PTYs; disable restored exact startup bytes", flush=True)


def _wait_sample(path: Path, previous: bytes | None = None) -> bytes:
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        if path.is_file():
            data = path.read_bytes()
            if data != previous:
                assert json.loads(data)["boot_id"] == read_boot_id()
                return data
        time.sleep(0.25)
    raise RuntimeError("launchd did not write the expected current-boot observation")


def _qualify_agent(executable: str, home: Path, env: dict[str, str]) -> None:
    label = "io.github.ayushparkara.termrecall.agents"
    domain = f"gui/{os.getuid()}"
    service = f"{domain}/{label}"
    _run("/bin/launchctl", "print", domain)
    if _run("/bin/launchctl", "print", service, check=False).returncode == 0:
        raise RuntimeError("The current login already has a TermRecall LaunchAgent")
    state = Path(env["XDG_STATE_HOME"])
    wrapper = home / "collect"
    wrapper.write_text(
        "#!/bin/sh\n"
        f"export HOME={shlex.quote(str(home))} XDG_STATE_HOME={shlex.quote(str(state))}\n"
        f"exec {shlex.quote(executable)} \"$@\"\n"
    )
    wrapper.chmod(0o700)
    plist = home / "Library" / "LaunchAgents" / f"{label}.plist"
    sample = state / "termrecall" / "agents-current-boot.json"
    try:
        _run(executable, "launchd", "enable", "--no-load", "--executable", str(wrapper), env=env)
        _run("/usr/bin/plutil", "-lint", str(plist))
        loaded = _run("/bin/launchctl", "print", service, check=False)
        assert loaded.returncode != 0 and not sample.exists()
        _run(executable, "launchd", "enable", "--executable", str(wrapper), env=env)
        loaded = _run("/bin/launchctl", "print", service)
        assert str(wrapper) in loaded.stdout
        first = _wait_sample(sample)
        second = _wait_sample(sample, first)
        _run(executable, "launchd", "disable", env=env)
        assert plistlib.loads(plist.read_bytes())["Disabled"] is True
        assert _run("/bin/launchctl", "print", service, check=False).returncode != 0
        _run(executable, "launchd", "remove", env=env)
        assert not plist.exists() and sample.read_bytes() == second
        print("Native launchd loaded the exact installed collector, refreshed its observation, and disabled it", flush=True)
    finally:
        if plist.exists():
            _run(executable, "launchd", "remove", env=env, check=False)


def main() -> None:
    if sys.platform != "darwin" or os.getuid() == 0:
        raise RuntimeError("This qualification requires an ordinary user in a native macOS login")
    executable = str(Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="termrecall-native-") as scratch:
        home = Path(scratch).resolve()
        zdotdir = home / "zshrc"
        zdotdir.mkdir(mode=0o700)
        env = {"HOME": str(home), "ZDOTDIR": str(zdotdir), "TERM": "xterm",
               "PATH": f"{Path(executable).parent}:/usr/bin:/bin:/usr/sbin:/sbin",
               "XDG_CONFIG_HOME": str(home / "config"), "XDG_STATE_HOME": str(home / "state")}
        _qualify_shells(executable, home, env)
        _qualify_agent(executable, home, env)


if __name__ == "__main__":
    main()
