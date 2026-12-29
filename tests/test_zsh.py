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
import sys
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
                    self.assertEqual(tokens[:4], [sys.executable, "-P", "-m", "termrecall.zsh_replay"])
                    expected = [terminal, "/fixture/zsh", str(project), *argv]
                    if terminal == "kitty":
                        # Kitty drops empty quoted arguments from session files,
                        # so the supervisor receives prefixed command arguments.
                        expected = ["--prefixed", terminal, "/fixture/zsh", str(project), *["x" + token for token in argv]]
                    self.assertEqual(tokens[4:], expected)
                native = ("codex", "resume", "session-id", "", "two words")
                (agent,) = adapter.plan((LaunchItem("tab", project, None, native, shell_kind="zsh"),))
                self.assertEqual(agent.level, RestorationLevel.RECONSTRUCTED)
                tokens = (shlex.split(agent.session.splitlines()[-1])[1:] if terminal == "kitty"
                          else list(agent.argv[agent.argv.index("--") + 1:]))
                expected = [terminal, "/fixture/zsh", str(project), *native]
                if terminal == "kitty":
                    expected = ["--prefixed", terminal, "/fixture/zsh", str(project), *["x" + token for token in native]]
                self.assertEqual(tokens[4:], expected)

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

def _replay_tokens(cwd: Path, argv: tuple[str, ...]) -> list[str]:
    from termrecall.adapters._launch import zsh_launch

    tokens, error = zsh_launch(
        lambda name: str(ZSH) if name == "zsh" else shutil.which(name),
        LaunchItem("tab", cwd, None, argv, shell_kind="zsh"),
        argv,
        adapter="gnome-terminal",
    )
    if error is not None:
        raise AssertionError(error)
    return list(tokens)


def _show_args_script(directory: Path, *, status: int = 0, wait: bool = False) -> Path:
    """A command that reports exactly what it received and where it ran."""
    script = directory / "show-args"
    script.write_text(
        "#!/bin/sh\n"
        'printf "CWD=%s\\n" "$PWD"\n'
        'printf "ARGC=%s\\n" "$#"\n'
        'index=1\n'
        'for argument in "$@"; do\n'
        '  printf "ARG%s=[%s]\\n" "$index" "$argument"\n'
        '  index=$((index + 1))\n'
        'done\n'
        'printf "BRIDGE_FD=%s\\n" "${TERMRECALL_BRIDGE_FD-unset}"\n'
        'printf "SHELL_ID=%s\\n" "${TERMRECALL_SHELL_ID-unset}"\n'
        'printf "SEQUENCE=%s\\n" "${TERMRECALL_COMMAND_SEQUENCE-unset}"\n'
        'printf "RESTORE_TITLE=%s\\n" "${TERMRECALL_RESTORE_TITLE-unset}"\n'
        + ('while [ ! -f finished ]; do sleep 0.05; done\n' if wait else '')
        + f"exit {status}\n"
    )
    script.chmod(0o700)
    return script


def _replay_environment(fixture: Path, **extra: str) -> dict[str, str]:
    return {
        "PATH": f"{fixture}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(fixture),
        "ZDOTDIR": str(fixture),
        "TERM": "xterm",
        "PS1": "replay-fixture> ",
        "PROMPT_SUBST": "0",
        "HISTFILE": "/dev/null",
        "PYTHONPATH": str(PROJECT / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
        **extra,
    }


def _read_pty(fd: int, marker: bytes, output: bytearray, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while marker not in output:
        if time.monotonic() >= deadline:
            raise AssertionError(bytes(output).decode(errors="replace"))
        readable, _, _ = select.select([fd], [], [], 0.1)
        if not readable:
            continue
        try:
            chunk = os.read(fd, 8192)
        except OSError:
            break
        if not chunk:
            break
        output.extend(chunk)


def _run_replay_pty(tokens: list[str], env: dict[str, str], *, marker: bytes) -> str:
    pid, terminal = pty.fork()
    output = bytearray()
    if pid == 0:
        os.execve(tokens[0], tokens, env)
    status = None
    try:
        _read_pty(terminal, marker, output)
        os.write(terminal, b"exit\n")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waited, raw = os.waitpid(pid, os.WNOHANG)
            if waited:
                status = os.waitstatus_to_exitcode(raw)
                break
            time.sleep(0.02)
    finally:
        os.close(terminal)
        if status is None:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
    return bytes(output).decode(errors="replace")


@unittest.skipUnless(ZSH and Path("/proc/self/stat").exists(),
                     "Zsh replay evidence requires Zsh and Linux procfs")
class ZshReplayPtyTests(unittest.TestCase):
    """The approved argv runs exactly, in the recorded directory, in a real PTY."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(
            tempfile.TemporaryDirectory(prefix="termrecall-zsh-replay-"))).resolve()
        self.recorded = self.root / "recorded cwd"
        self.recorded.mkdir()
        self.fixture = self.root / "zsh-home"
        self.fixture.mkdir(mode=0o700)
        (self.fixture / ".zshrc").write_text("print -r -- RESUMED_PROMPT\nPS1='replay-fixture> '\n")
        self.env = _replay_environment(self.fixture)

    def test_replay_runs_the_approved_argv_in_the_recorded_directory(self):
        script = _show_args_script(self.root)
        argv = (str(script), "", "two words", "plain")
        text = _run_replay_pty(_replay_tokens(self.recorded, argv), self.env, marker=b"RESUMED_PROMPT")
        self.assertIn(f"CWD={self.recorded}", text)
        self.assertIn("ARGC=3", text)
        self.assertIn("ARG1=[]", text)
        self.assertIn("ARG2=[two words]", text)
        self.assertIn("ARG3=[plain]", text)
        self.assertIn("RESUMED_PROMPT", text)

    def test_a_failing_replay_reports_its_status_and_still_opens_a_prompt(self):
        script = _show_args_script(self.root, status=3)
        text = _run_replay_pty(_replay_tokens(self.recorded, (str(script),)), self.env,
                               marker=b"RESUMED_PROMPT")
        self.assertIn("termrecall: command exited with status 3", text)
        self.assertIn("RESUMED_PROMPT", text)

    def test_a_headless_replay_is_refused(self):
        script = _show_args_script(self.root)
        result = subprocess.run(
            _replay_tokens(self.recorded, (str(script),)), env=self.env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to replay without an interactive terminal", result.stderr)
        self.assertNotIn("ARGC=", result.stdout)
        self.assertNotIn("CWD=", result.stdout)

    def test_the_replayed_command_inherits_no_capture_plumbing(self):
        script = _show_args_script(self.root)
        env = _replay_environment(
            self.fixture,
            TERMRECALL_BRIDGE_FD="9", TERMRECALL_BRIDGE_PID="4242",
            TERMRECALL_SHELL_ID="a" * 32, TERMRECALL_COMMAND_SEQUENCE="7",
            TERMRECALL_ACTIVE_COMMAND="7", TERMRECALL_RESTORE_TITLE="Replayed tab",
        )
        text = _run_replay_pty(_replay_tokens(self.recorded, (str(script),)), env,
                               marker=b"RESUMED_PROMPT")
        self.assertIn("BRIDGE_FD=unset", text)
        self.assertIn("SHELL_ID=unset", text)
        self.assertIn("SEQUENCE=unset", text)
        self.assertIn("RESTORE_TITLE=unset", text)


async def _verify_replay_capture(tmp_path: Path, store: SnapshotStore) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    fixture = tmp_path / "zsh-home"
    fixture.mkdir(mode=0o700)
    _write_bridge(fixture)
    module_path = ""
    if ZSH_MODULE_ROOT:
        module_path = f'module_path=({shlex.quote(ZSH_MODULE_ROOT)} "${{module_path[@]}}")\n'
    (fixture / ".zshrc").write_text(
        f"{module_path}PS1='replay-fixture> '\n"
        f"source {shlex.quote(str(ZSH_HOOK))}\n"
        "print -r -- RESUMED_PROMPT\n"
    )
    env = _zsh_environment(home, runtime, fixture)
    env.update(
        TERMRECALL_BRIDGE_FD="9", TERMRECALL_BRIDGE_PID="4242",
        TERMRECALL_SHELL_ID="a" * 32, TERMRECALL_COMMAND_SEQUENCE="7",
        TERMRECALL_ACTIVE_COMMAND="7", TERMRECALL_RESTORE_TITLE="Replayed tab",
    )
    server = TermRecallServer(
        runtime / "termrecall/service.sock",
        os.getuid(),
        EngineState(Snapshot(1, 0, 0.0, ()), {}, 0),
        CheckpointManager(store, lambda: server.state.snapshot, time.monotonic, asyncio.sleep),
        store,
        home=home,
    )
    recorded = tmp_path / "recorded cwd"
    recorded.mkdir()
    script = _show_args_script(tmp_path, wait=True)
    argv = (str(script), "", "two words")
    pid, terminal = pty.fork()
    output = bytearray()
    if pid == 0:
        os.execve(_replay_tokens(recorded, argv)[0], _replay_tokens(recorded, argv), env)
    status = None
    try:
        await server.start()
        await _read_until(terminal, b"RESTORE_TITLE=unset", output)
        (replay,) = [s for s in server.state.snapshot.shells if s.identity.pid == pid]
        assert replay.shell_id != "a" * 32 and replay.shell_kind == "zsh"
        assert replay.command is not None and replay.command.active and replay.command.argv == argv, replay
        assert replay.cwd == str(recorded) and replay.title == "Replayed tab", replay
        (recorded / "finished").touch()
        await _read_until(terminal, b"RESUMED_PROMPT", output)
        text = bytes(output).decode(errors="replace")
        assert f"CWD={recorded}" in text, text
        assert "ARGC=2" in text, text
        assert "ARG1=[]" in text, text
        assert "ARG2=[two words]" in text, text
        assert "BRIDGE_FD=unset" in text, text
        assert "SHELL_ID=unset" in text, text
        assert "RESTORE_TITLE=unset" in text, text

        # The resumed shell registers a session of its own: live capture is back.
        await _wait_for(lambda: any(s.identity.pid == pid and s.shell_id != replay.shell_id
                                    for s in server.state.snapshot.shells))
        (resumed,) = [s for s in server.state.snapshot.shells if s.identity.pid == pid and s.shell_id != replay.shell_id]
        assert resumed.shell_kind == "zsh"
        ended = next(s for s in server.state.snapshot.shells if s.shell_id == replay.shell_id)
        assert ended.command is None and ended.termination is TerminationKind.EXPLICIT_EXIT, ended
        # The restore title survived the replay and reached the resumed shell.
        await _wait_for(lambda: any(
            s.shell_id == resumed.shell_id and s.title == "Replayed tab"
            for s in server.state.snapshot.shells
        ))

        os.write(terminal, b"sleep 0.6; printf 'resumed-capture-ok\\n'\n")
        await _wait_for(lambda: any(
            s.shell_id == resumed.shell_id and s.command is not None and s.command.sequence == 1
            for s in server.state.snapshot.shells
        ))
        resumed = next(s for s in server.state.snapshot.shells if s.shell_id == resumed.shell_id)
        assert "resumed-capture-ok" in resumed.command.display, resumed.command.display
        # A line the scanner cannot prove records no argv, even here.
        assert resumed.command.argv is None, resumed.command.argv
        assert all("show-args" not in (shell.command.display if shell.command else "")
                   for shell in server.state.snapshot.shells)

        os.write(terminal, b"exit\n")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waited, raw_status = os.waitpid(pid, os.WNOHANG)
            if waited:
                status = os.waitstatus_to_exitcode(raw_status)
                break
            await asyncio.sleep(0.02)
    finally:
        os.close(terminal)
        if status is None:
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        await server.close()


@unittest.skipUnless(ZSH and shutil.which("cc") and Path("/proc/self/stat").exists(),
                     "Zsh replay capture requires Zsh, a C compiler and Linux procfs")
class ZshReplayCaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_replay_is_captured_until_the_interactive_shell_takes_over(self):
        with tempfile.TemporaryDirectory(prefix="termrecall-zsh-replay-") as root:
            with SnapshotStore(Path(root) / "state") as store:
                await _verify_replay_capture(Path(root), store)


@unittest.skipUnless(ZSH, "the Zsh hook frame test requires Zsh")
class ZshHookFrameTests(unittest.TestCase):
    """Every frame the hook writes must be valid JSON and carry exact words.

    A malformed frame is dropped silently by the bridge, which loses the whole
    command, so this is checked directly against a real Zsh rather than only
    through the service.
    """

    def _frames(self, lines: list[str], *, executed: str | None = None) -> list[dict]:
        import json

        fixture = Path(self.enterContext(
            tempfile.TemporaryDirectory(prefix="termrecall-zsh-frames-"))).resolve()
        module_path = ""
        if ZSH_MODULE_ROOT:
            module_path = f'module_path=({shlex.quote(ZSH_MODULE_ROOT)} "${{module_path[@]}}")\n'
        script = (
            module_path
            + f"source {shlex.quote(str(ZSH_HOOK))}\n"
            + "__termrecall_queue() { print -r -- \"FRAME:$1\"; }\n"
            + 'for line in "$@"; do __termrecall_preexec "$line" "" "${EXECUTED:-$line}"; done\n'
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(fixture),
            "ZDOTDIR": str(fixture),
            "TERM": "xterm",
            "GNOME_TERMINAL_SCREEN": "fixture",
            "TERMRECALL_BRIDGE_PID": "placeholder",
            "TERMRECALL_SHELL_ID": "a" * 32,
            "TERMRECALL_COMMAND_SEQUENCE": "0",
            "EXECUTED": executed or "",
        }
        result = subprocess.run(
            [str(ZSH), "-f", "-i", "-c", script, "zsh", *lines],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        frames = []
        for line in result.stdout.splitlines():
            if not line.startswith("FRAME:"):
                continue
            try:
                frames.append(json.loads(line[len("FRAME:"):]))
            except ValueError as exc:
                self.fail(f"hook wrote a malformed frame {line!r}: {exc}")
        return frames

    def test_a_literal_line_is_captured_with_its_exact_words(self):
        (frame,) = self._frames(["/usr/bin/printf hello '' 'two words'"])
        self.assertEqual(frame["type"], "command_started")
        self.assertEqual(frame["command_sequence"], 1)
        self.assertEqual(frame["command"], "/usr/bin/printf hello '' 'two words'")
        self.assertEqual(frame["argv"], ["/usr/bin/printf", "hello", "", "two words"])

    def test_alias_expansion_and_builtin_are_captured_without_argv(self):
        (alias,) = self._frames(["sleep 5"], executed="sleep 10")
        (builtin,) = self._frames(["printf hello"])
        self.assertNotIn("argv", alias)
        self.assertNotIn("argv", builtin)

    def test_oversized_argv_still_captures_the_command(self):
        line = "/usr/bin/printf " + " ".join(["word"] * 64)
        (frame,) = self._frames([line])
        self.assertEqual(frame["command"], line)
        self.assertNotIn("argv", frame)

    def test_every_captured_line_produces_one_valid_frame(self):
        lines = [
            "printf hello",
            "printf hello '' 'two words'",
            'printf "quoted arg" plain',
            "printf a\\ b",
            "sleep 0.4; printf 'native-command-ok\\n' >&2; false",
            "printf $HOME",
            "printf *",
        ]
        frames = self._frames(lines)
        self.assertEqual(len(frames), len(lines))
        self.assertEqual([frame["command"] for frame in frames], lines)
        self.assertEqual([frame["command_sequence"] for frame in frames],
                         list(range(1, len(lines) + 1)))

    def test_an_expanding_line_reports_the_words_the_shell_derived(self):
        # The shell reports the line as typed; the service refuses it because
        # it cannot prove those words from the text.
        (frame,) = self._frames(["/usr/bin/printf $HOME"])
        self.assertEqual(frame["argv"], ["/usr/bin/printf", "$HOME"])
        from termrecall.zsh_argv import ZshArgvError, verify_zsh_argv

        with self.assertRaises(ZshArgvError):
            verify_zsh_argv(frame["command"], frame["argv"])

    def test_a_line_the_hook_cannot_encode_is_not_queued(self):
        self.assertEqual(self._frames(["printf a\x01b"]), [])
