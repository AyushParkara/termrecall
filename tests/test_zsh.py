# SPDX-License-Identifier: GPL-3.0-or-later
"""Native Zsh 5.9 interactive capture through a real PTY and service bridge."""
from __future__ import annotations

import asyncio
import os
import pty
import shlex
import shutil
import select
import signal
import subprocess
import tempfile
import unittest
import time
from pathlib import Path
from textwrap import dedent

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import create_adapter
from termrecall.checkpoint import CheckpointManager
from termrecall.model import (
    CommandDisposition, CommandRecord, ProcessIdentity, RecoveryItemRecord, RecoveryRecord, RestorationLevel, ShellRecord,
    Snapshot, TerminationKind, snapshot_from_dict, snapshot_to_dict,
)
from termrecall.recovery import build_attempt
from termrecall.server import TermRecallServer
from termrecall.state import EngineState
from termrecall.store import SnapshotStore

ZSH = os.environ.get("TERMRECALL_TEST_ZSH") or shutil.which("zsh")
ZSH_MODULE_ROOT = os.environ.get("TERMRECALL_TEST_ZSH_MODULE_PATH")


PROJECT = Path(__file__).resolve().parents[1]
ZSH_HOOK = PROJECT / "src/termrecall/data/zsh/termrecall.zsh"


def _zsh_environment(home: Path, runtime: Path, fixture: Path) -> dict[str, str]:
    helper = fixture / "termrecall-nonblock"
    subprocess.run(
        ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
         str(PROJECT / "native/termrecall-nonblock.c"), "-o", str(helper)],
        check=True,
    )
    # The native executable is supplied separately from the host.  Its modules
    # must be resolved below the same extracted root, not the host's /usr/lib.
    return {
        "PATH": f"{fixture}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(home),
        "ZDOTDIR": str(fixture),
        "TERM": "xterm",
        "TERM_PROGRAM": "gnome-terminal",
        "GNOME_TERMINAL_SCREEN": "fixture",
        "PS1": "zsh-fixture> ",
        "PROMPT_SUBST": "0",
        "HISTFILE": "/dev/null",
        "PYTHONPATH": str(PROJECT / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_RUNTIME_DIR": str(runtime),
    }


def _write_bridge(fixture: Path) -> None:
    bridge = fixture / "termrecall-bridge"
    bridge.write_text("#!/usr/bin/env python3\n" + dedent("""\
        from termrecall.bridge import bridge_main
        bridge_main()
        """))
    bridge.chmod(0o700)


async def _wait_for(predicate, timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.02)


async def _read_until(fd: int, marker: bytes, output: bytearray, timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while marker not in output:
            readable, _, _ = select.select([fd], [], [], 0)
            if readable:
                try:
                    chunk = os.read(fd, 8192)
                except OSError as exc:
                    raise AssertionError(bytes(output).decode(errors="replace")) from exc
                if not chunk:
                    raise AssertionError(bytes(output).decode(errors="replace"))
                output.extend(chunk)
            else:
                await asyncio.sleep(0.02)


async def _verify_capture(tmp_path: Path, store: SnapshotStore, explicit_exit: bool) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    server = TermRecallServer(
        runtime / "termrecall/service.sock",
        os.getuid(),
        EngineState(Snapshot(1, 0, 0.0, ()), {}, 0),
        CheckpointManager(store, lambda: server.state.snapshot, time.monotonic, asyncio.sleep),
        store,
        home=home,
    )
    fixture = tmp_path / "zsh-home"
    fixture.mkdir(mode=0o700)
    _write_bridge(fixture)
    cwd = tmp_path / "zsh cwd with spaces"
    cwd.mkdir()
    other = tmp_path / "other cwd"
    other.mkdir()
    module_path = ""
    if ZSH_MODULE_ROOT:
        module_path = f'module_path=({shlex.quote(ZSH_MODULE_ROOT)} "${{module_path[@]}}")\n'
    zshrc = f"""{module_path}
# Existing user hooks must remain installed and retain their status.
old_precmd() {{ print -r -- OLD_PRECMD:$?; return 0; }}
old_preexec() {{ print -r -- OLD_PREEXEC:$1; return 0; }}
old_chpwd() {{ print -r -- OLD_CHPWD:$PWD; return 0; }}
old_zshexit() {{ print -r -- OLD_EXIT:$?; return 0; }}
precmd_functions=(old_precmd)
preexec_functions=(old_preexec)
chpwd_functions=(old_chpwd)
zshexit_functions=(old_zshexit)
source {shlex.quote(str(ZSH_HOOK))}
# The package hook must be idempotent when a user re-sources it.
source {shlex.quote(str(ZSH_HOOK))}
[[ -o extendedglob ]] && print -r -- EXTENDEDGLOB_CHANGED
late_precmd() {{ print -r -- LATE_PRECMD; }}
precmd_functions+=(late_precmd)
print -r -- HOOKS:${{#precmd_functions}}:${{#preexec_functions}}:${{#chpwd_functions}}:${{#zshexit_functions}}
print -r -- BRIDGE:${{TERMRECALL_BRIDGE_PID-unset}}:${{TERMRECALL_BRIDGE_FD-unset}}
"""
    (fixture / ".zshrc").write_text(zshrc)
    env = _zsh_environment(home, runtime, fixture)
    pid, terminal = pty.fork()
    output = bytearray()
    if pid == 0:
        os.chdir(cwd)
        os.execve(str(ZSH), ["zsh", "-d", "-i"], env)
    status = None
    try:
        await server.start()
        await _read_until(terminal, b"OLD_PRECMD:0", output)
        assert b"HOOKS:3:2:2:2" in output
        assert b"EXTENDEDGLOB_CHANGED" not in output
        assert b"BRIDGE:unset:unset" not in output
        assert output.count(b"OLD_PRECMD") == 1
        await _wait_for(lambda: any(s.identity.pid == pid for s in server.state.snapshot.shells))
        shell = next(s for s in server.state.snapshot.shells if s.identity.pid == pid)
        assert shell.cwd == str(cwd)
        assert shell.command is None

        os.write(terminal, b"sleep 0.4; printf 'native-command-ok\\n' >&2; false\n")
        await _wait_for(lambda: (
            (current := next(s for s in server.state.snapshot.shells if s.identity.pid == pid)).command is not None
            and current.command.sequence == 1
        ))
        await _read_until(terminal, b"OLD_PRECMD:1\r\nLATE_PRECMD\r\n", output)
        await _wait_for(lambda: (
            (current := next(s for s in server.state.snapshot.shells if s.identity.pid == pid)).command is None
            and current.last_sequence >= 4
        ))
        text = bytes(output).decode(errors="replace")
        assert "OLD_PREEXEC:sleep 0.4; printf 'native-command-ok\\n' >&2; false" in text
        assert "\r\nnative-command-ok\r\n" in text

        os.write(terminal, f"cd {shlex.quote(str(other))}\n".encode())
        await _read_until(terminal, b"OLD_CHPWD:", output)
        await _wait_for(lambda: next(s for s in server.state.snapshot.shells if s.identity.pid == pid).cwd == str(other))
        assert next(s for s in server.state.snapshot.shells if s.identity.pid == pid).shell_kind == "zsh"

        code = 7 if explicit_exit else 0
        os.write(terminal, b"exit 7\n" if explicit_exit else b"\x04")
        await _read_until(terminal, f"OLD_EXIT:{code}".encode(), output)
        if explicit_exit:
            await _wait_for(lambda: next(s for s in server.state.snapshot.shells if s.identity.pid == pid).termination is TerminationKind.EXPLICIT_EXIT)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waited, raw_status = os.waitpid(pid, os.WNOHANG)
            if waited:
                status = os.waitstatus_to_exitcode(raw_status)
                break
            await asyncio.sleep(0.02)
        assert status == code, bytes(output).decode(errors="replace")
        assert b"you have running jobs" not in output
        if not explicit_exit:
            assert next(s for s in server.state.snapshot.shells if s.identity.pid == pid).termination is None
    finally:
        os.close(terminal)
        if status is None:
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
        cleanup_deadline = time.monotonic() + 2
        while time.monotonic() < cleanup_deadline:
            try:
                waited, _ = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                break
            if waited:
                break
            await asyncio.sleep(0.02)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        await server.close()


def _verify_saturated_pipe(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    fixture = tmp_path / "zsh-home"
    fixture.mkdir(mode=0o700)
    stalled_bridge = fixture / "termrecall-bridge"
    stalled_bridge.write_text("#!/bin/sh\nexec /bin/sleep 8\n")
    stalled_bridge.chmod(0o700)
    (fixture / ".zshrc").write_text(f"source {shlex.quote(str(ZSH_HOOK))}\n")
    env = _zsh_environment(home, runtime, fixture)
    result = subprocess.run(
        [ZSH, "-d", "-i", "-c", """
            [[ -n ${TERMRECALL_BRIDGE_FD-} ]] || exit 2
            payload=${(l:2048::x:)empty}
            repeat 128; do __termrecall_queue "$payload"; done
            [[ -z ${TERMRECALL_BRIDGE_FD-} ]] || exit 3
            __termrecall_zsh_uninstall
            print -r -- shell-responsive
        """],
        env=env,
        cwd=home,
        check=True,
        capture_output=True,
        text=True,
        timeout=3,
    )
    assert result.stdout.strip() == "shell-responsive"


@unittest.skipUnless(ZSH and shutil.which("cc") and Path("/proc/self/stat").exists(),
                     "native Zsh capture requires Zsh, a C compiler and Linux procfs")
class NativeZshTests(unittest.IsolatedAsyncioTestCase):
    async def test_registers_activity_prompt_return_and_explicit_exit(self):
        await self._check_capture(explicit_exit=True)

    async def test_eof_is_not_an_explicit_exit(self):
        await self._check_capture(explicit_exit=False)

    async def _check_capture(self, *, explicit_exit: bool):
        with tempfile.TemporaryDirectory(prefix="termrecall-zsh-test-") as root:
            with SnapshotStore(Path(root) / "state") as store:
                await _verify_capture(Path(root), store, explicit_exit)

    def test_full_pipe_leaves_interactive_shell_responsive(self):
        with tempfile.TemporaryDirectory(prefix="termrecall-zsh-test-") as root:
            _verify_saturated_pipe(Path(root))


class ZshReconstructionTests(unittest.TestCase):
    def test_optional_shell_kind_round_trips_and_legacy_rows_decode(self):
        shell = ShellRecord("shell-test", ProcessIdentity("old", 42, 12), "kitty", "/project", 1, None, None,
                            shell_kind="zsh")
        encoded = snapshot_to_dict(Snapshot(1, 1, 1.0, (shell,)))
        self.assertEqual(snapshot_from_dict(encoded).shells[0].shell_kind, "zsh")
        del encoded["shells"][0]["shell_kind"]
        self.assertIsNone(snapshot_from_dict(encoded).shells[0].shell_kind)

    def test_recorded_terminal_plans_direct_zsh_and_skips_if_missing(self):
        project = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for terminal in ("kitty", "gnome-terminal"):
            with self.subTest(terminal=terminal):
                shell = ShellRecord("tab", ProcessIdentity("old", 42, 12), terminal, str(project), 1, None, None,
                                    shell_kind="zsh")
                record = RecoveryRecord(1, "workspace", 1, 1.0, (RecoveryItemRecord("tab", shell, "previous_boot"),), (), ())
                installed = {terminal: f"/fixture/{terminal}", "zsh": "/fixture/zsh"}
                adapter = create_adapter(terminal, installed.get)
                _, (action,) = build_attempt(record, ("tab",), frozenset(), adapter, home=project)
                self.assertEqual(action.level, RestorationLevel.PARTIAL)
                if terminal == "kitty":
                    self.assertEqual(shlex.split(action.session.splitlines()[-1]), ["launch", "/fixture/zsh", "-i"])
                    self.assertNotIn("bash -c", action.session)
                else:
                    self.assertEqual(action.argv[-3:], ("--", "/fixture/zsh", "-i"))
                del installed["zsh"]
                _, (missing,) = build_attempt(record, ("tab",), frozenset(), adapter, home=project)
                self.assertEqual(missing.level, RestorationLevel.UNAVAILABLE)

    def test_approved_replay_runs_the_recorded_zsh_argv(self):
        project = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        argv = ("printf", "hello", "", "two words")
        command = shlex.join(argv)
        captured = CommandRecord(1, command, command, CommandDisposition.REPLAYABLE, True, argv)
        for terminal in ("kitty", "gnome-terminal"):
            with self.subTest(terminal=terminal):
                shell = ShellRecord("tab", ProcessIdentity("old", 42, 12), terminal, str(project),
                                    1, captured, None, shell_kind="zsh")
                record = RecoveryRecord(1, "workspace", 1, 1.0,
                                        (RecoveryItemRecord("tab", shell, "previous_boot"),), (), ())
                installed = {name: f"/fixture/{name}" for name in (terminal, "zsh", "printf", "codex")}
                adapter = create_adapter(terminal, installed.get)
                for approved in (frozenset(), frozenset({"tab"})):
                    _, (action,) = build_attempt(record, ("tab",), approved, adapter, installed.get, home=project)
                    tokens = (shlex.split(action.session.splitlines()[-1])[1:] if terminal == "kitty"
                              else list(action.argv[action.argv.index("--") + 1:]))
                    if not approved:
                        self.assertEqual(tokens, ["/fixture/zsh", "-i"])
                        self.assertEqual(action.level, RestorationLevel.PARTIAL)
                        continue
                    self.assertEqual(action.level, RestorationLevel.RECONSTRUCTED)
                    self.assertEqual(tokens[:3], ["/fixture/zsh", "-f", "-c"])
                    expected = [str(project), *argv]
                    if terminal == "kitty":
                        # Kitty drops empty quoted arguments from session files,
                        # so every token is prefixed and un-prefixed in Zsh.
                        expected = ["x" + token for token in expected]
                    self.assertEqual(tokens[5:], expected)
                native = ("codex", "resume", "session-id", "", "two words")
                (agent,) = adapter.plan((LaunchItem("tab", project, None, native, shell_kind="zsh"),))
                self.assertEqual(agent.level, RestorationLevel.RECONSTRUCTED)
                tokens = (shlex.split(agent.session.splitlines()[-1])[1:] if terminal == "kitty"
                          else list(agent.argv[agent.argv.index("--") + 1:]))
                expected = [str(project), *native]
                if terminal == "kitty":
                    expected = ["x" + token for token in expected]
                self.assertEqual(tokens[5:], expected)

    def test_zsh_without_recorded_argv_never_replays_a_command(self):
        project = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        argv = ("printf", "hello", "world")
        command = shlex.join(argv)
        captured = CommandRecord(1, command, command, CommandDisposition.REPLAYABLE, True)
        for terminal in ("kitty", "gnome-terminal"):
            with self.subTest(terminal=terminal):
                shell = ShellRecord("tab", ProcessIdentity("old", 42, 12), terminal, str(project),
                                    1, captured, None, shell_kind="zsh")
                record = RecoveryRecord(1, "workspace", 1, 1.0,
                                        (RecoveryItemRecord("tab", shell, "previous_boot"),), (), ())
                installed = {name: f"/fixture/{name}" for name in (terminal, "zsh", "printf")}
                adapter = create_adapter(terminal, installed.get)
                _, (action,) = build_attempt(
                    record, ("tab",), frozenset({"tab"}), adapter, installed.get, home=project,
                )
                tokens = (shlex.split(action.session.splitlines()[-1])[1:] if terminal == "kitty"
                          else list(action.argv[action.argv.index("--") + 1:]))
                self.assertEqual(tokens, ["/fixture/zsh", "-i"])
                self.assertEqual(action.level, RestorationLevel.PARTIAL)
                self.assertIn("recorded command arguments unavailable", action.warnings)
