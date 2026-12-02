# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installed Codex CLI against a mock model and an isolated profile."""
import asyncio
import fcntl
import json
import os
import pty
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from textwrap import dedent

import pytest

from tests.conftest import SystemHarness
from termrecall.paths import read_boot_id
from termrecall.state import EngineState


class MockModel(ThreadingHTTPServer):
    """Answers every Responses request with one short assistant message."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.requests = 0
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            self.server.requests += 1
            rid = f"resp_{self.server.requests}"
            usage = {"input_tokens": 1, "input_tokens_details": None, "output_tokens": 1,
                     "output_tokens_details": None, "total_tokens": 2}
            events = [
                ("response.created", {"type": "response.created", "response": {"id": rid}}),
                ("response.output_item.done", {"type": "response.output_item.done", "item": {
                    "type": "message", "role": "assistant", "id": f"msg_{rid}",
                    "content": [{"type": "output_text", "text": "ok"}]}}),
                ("response.completed", {"type": "response.completed", "response": {"id": rid, "usage": usage}}),
            ]
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.end_headers()
            for name, data in events:
                self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()


def trusted_profile(codex_home: Path, env: dict[str, str], port: int, daemon: bool = False) -> None:
    """Register TermRecall's hook in an isolated profile and trust it as Codex requires."""
    from termrecall.codex_capture import hook_command

    codex_home.mkdir(parents=True)
    config = codex_home / "config.toml"
    config.write_text(dedent(f"""\
        model = "mock"
        model_provider = "mock"
        [model_providers.mock]
        name = "mock"
        base_url = "http://127.0.0.1:{port}/v1"
        wire_api = "responses"
        requires_openai_auth = false
        [features]
        hooks = true
        daemon_auto_start = {str(daemon).lower()}
        """))
    hooks = codex_home / "hooks.json"
    hooks.write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": hook_command()}]}]}}))
    requests = "\n".join((
        json.dumps({"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "termrecall-test", "version": "1"}}}),
        json.dumps({"method": "initialized"}),
        json.dumps({"id": 2, "method": "hooks/list", "params": {"cwds": [str(codex_home)]}}),
    ))
    server = subprocess.Popen(["codex", "app-server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env=env, text=True)
    try:
        server.stdin.write(requests + "\n")
        server.stdin.flush()
        listed = None
        for line in server.stdout:
            message = json.loads(line)
            if message.get("id") == 2:
                listed = message["result"]["data"][0]["hooks"]
                break
    finally:
        server.kill()
        server.wait()
    hook, = (h for h in listed if h["sourcePath"] == str(hooks))
    assert hook["eventName"] == "sessionStart" and hook["trustStatus"] == "untrusted"
    with config.open("a") as handle:
        handle.write(f'[hooks.state."{hook["key"]}"]\ntrusted_hash = "{hook["currentHash"]}"\n')


def type_line(terminal: int, text: str) -> None:
    """Codex's composer treats a fast Enter as part of a paste."""
    os.write(terminal, text.encode())
    time.sleep(1.2)
    os.write(terminal, b"\r")


def stop_daemon(codex_home: Path) -> None:
    """Codex leaves its managed App Server running after the tabs close."""
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if str(codex_home) in (entry / "cmdline").read_bytes().decode(errors="replace"):
                os.kill(int(entry.name), signal.SIGTERM)
        except (OSError, ValueError):
            pass


@pytest.mark.asyncio
@pytest.mark.parametrize("daemon", [False, True], ids=["in-process", "shared-app-server"])
async def test_real_codex_tabs_report_new_forked_cleared_and_resumed_threads(tmp_path, monkeypatch, daemon):
    codex = shutil.which("codex")
    if not codex:
        pytest.skip("Codex is not installed")
    project = Path(__file__).resolve().parents[2]
    harness = SystemHarness(tmp_path)
    harness.server.current_boot_id = read_boot_id()
    cwd = tmp_path / "project with spaces"
    cwd.mkdir()
    helper = tmp_path / "nonblock"
    subprocess.run(["cc", str(project / "native/termrecall-nonblock.c"), "-o", str(helper)], check=True)
    bridge = tmp_path / "bridge"
    bridge.write_text(f"#!{sys.executable}\nfrom termrecall.bridge import bridge_main\nbridge_main()\n")
    bridge.chmod(0o700)
    rc = tmp_path / "bashrc"
    rc.write_text(f"source {shlex.quote(str(project / 'src/termrecall/data/bash/termrecall.bash'))}\n")
    codex_home = tmp_path / "codex-home"
    model = MockModel()
    env = {
        "PATH": os.pathsep.join((str(Path(codex).resolve().parent), str(Path(codex).parent), "/usr/bin", "/bin")),
        "HOME": str(harness.home), "CODEX_HOME": str(codex_home), "HISTFILE": "/dev/null",
        "TERM": "xterm-256color", "PS1": "fixture> ", "NO_COLOR": "1",
        "PYTHONPATH": str(project / "src"), "PYTHONDONTWRITEBYTECODE": "1",
        "GNOME_TERMINAL_SCREEN": "fixture", "TERMRECALL_SOCKET": str(harness.socket_path),
        "TERMRECALL_BRIDGE_PROGRAM": str(bridge), "TERMRECALL_NONBLOCK_PROGRAM": str(helper),
    }
    trusted_profile(codex_home, env, model.server_address[1], daemon)
    terminals = []
    screens: dict[int, bytearray] = {}

    def drain():
        # The TUI repaints constantly; an unread PTY would eventually block it.
        for _, terminal in terminals:
            while True:
                try:
                    chunk = os.read(terminal, 65536)
                except (BlockingIOError, OSError):
                    break
                if not chunk:
                    break
                screens.setdefault(terminal, bytearray()).extend(chunk)

    async def wait_for(predicate, timeout=40):
        try:
            async with asyncio.timeout(timeout):
                while True:
                    drain()
                    if predicate():
                        return
                    await asyncio.sleep(.1)
        except TimeoutError:
            tails = {t: bytes(b[-600:]).decode(errors="replace") for t, b in screens.items()}
            raise AssertionError(f"timed out; observed={observed()} screens={tails}") from None

    def observed():
        return {s.identity.pid: s.codex_binding.session_id if s.codex_binding else None
                for s in harness.server.state.snapshot.shells}

    def rollouts():
        return {p.name.rsplit("-", 5)[-5:] and p.stem[-36:]: p for p in (codex_home / "sessions").rglob("rollout-*.jsonl")}

    def open_tab(directory):
        pid, terminal = pty.fork()
        if pid == 0:
            os.chdir(directory)
            os.execve("/bin/bash", ["bash", "--noprofile", "--rcfile", str(rc), "-i"], env)
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        os.set_blocking(terminal, False)
        terminals.append((pid, terminal))
        return pid, terminal

    await harness.start()
    try:
        first, one = open_tab(cwd)
        second, two = open_tab(cwd)
        for pid in (first, second):
            await wait_for(lambda: pid in observed())
        os.write(one, b"codex\r")
        os.write(two, b"codex\r")
        await wait_for(lambda: all(b"Ask Codex" in bytes(screens.get(t, b"")) for t in (one, two)))
        # Codex creates the thread, and runs SessionStart, on the first turn.
        assert observed() == {first: None, second: None}
        if daemon:
            # Codex's default shared App Server runs both tabs' hooks in the first
            # tab's environment, so no thread may be attributed to either tab.
            type_line(one, "first turn")
            type_line(two, "other tab turn")
            await wait_for(lambda: model.requests >= 2)
            await asyncio.sleep(3)
            assert observed() == {first: None, second: None}
            return
        type_line(one, "first turn")
        await wait_for(lambda: observed().get(first))
        started = observed()[first]
        assert observed()[second] is None and started in rollouts()
        type_line(two, "other tab turn")
        await wait_for(lambda: observed().get(second))
        other = observed()[second]
        assert other != started and other in rollouts()

        # /new and /fork report the thread the tab is now in; /clear does too.
        type_line(one, "/new")
        type_line(one, "after new")
        await wait_for(lambda: observed().get(first) not in {None, started})
        fresh = observed()[first]
        assert rollouts()[fresh].name.endswith(f"-{fresh}.jsonl") and observed()[second] == other
        type_line(one, "/fork")
        type_line(one, "after fork")
        await wait_for(lambda: observed().get(first) not in {None, started, fresh})
        fork = observed()[first]
        assert fork in rollouts() and observed()[second] == other
        type_line(one, "/clear")
        type_line(one, "after clear")
        await wait_for(lambda: observed().get(first) not in {None, started, fresh, fork})
        cleared = observed()[first]

        # The reported ID is the one `codex resume` and the App Server know.
        await harness.snapshot()
        checkpoint = harness.store.load_latest()
        assert {s.codex_binding.session_id for s in checkpoint.shells} == {cleared, other}
        from termrecall.codex_capture import resolve_bound_codex
        for shell in checkpoint.shells:
            assert resolve_bound_codex(shell.codex_binding, harness.home, {"CODEX_HOME": str(codex_home)}) == (
                "env", f"CODEX_HOME={codex_home}", "codex", "resume", shell.codex_binding.session_id)
        assert time.time() - 120 <= checkpoint.captured_at <= time.time()

        # Leaving Codex clears the binding. Codex exits on one Ctrl-C at an idle prompt.
        os.write(one, b"\x03")
        await wait_for(lambda: observed().get(first) is None)
        await asyncio.sleep(.5)
        os.write(one, b"exit\r")
        await wait_for(lambda: any(s.identity.pid == first and s.termination for s in harness.server.state.snapshot.shells))

        # Launch the exact argv a restored GNOME tab would receive in a fresh PTY.
        from termrecall.adapters.base import LaunchItem
        from termrecall.adapters.gnome import GnomeTerminalAdapter
        from termrecall.installer_contract import resolve_lifecycle_paths
        from tests.lifecycle.test_cli import _install_prior

        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
            if key in env:
                monkeypatch.setenv(key, env[key])
            else:
                monkeypatch.delenv(key, raising=False)
        install = resolve_lifecycle_paths(env, harness.home)
        _install_prior(install, bash=True, autostart=False)
        install.bash_integration.write_bytes(rc.read_bytes())
        native = ("env", f"CODEX_HOME={codex_home}", "codex", "resume", cleared)
        adapter = GnomeTerminalAdapter(lambda name: "/bin/true" if name == "gnome-terminal" else shutil.which(name))
        action, = adapter.plan((LaunchItem("reopened", cwd, None, native),))
        child = action.argv[action.argv.index("--") + 1:]
        assert tuple(child[-5:]) == native
        reopened, terminal = pty.fork()
        if reopened == 0:
            os.chdir(harness.home)
            os.execvpe(child[0], child, env)
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        os.set_blocking(terminal, False)
        terminals.append((reopened, terminal))
        await wait_for(lambda: reopened in observed() and b"Ask Codex" in bytes(screens.get(terminal, b"")))
        type_line(terminal, "resumed turn")
        await wait_for(lambda: observed().get(reopened) == cleared)
        assert observed()[second] == other
    finally:
        for pid, terminal in terminals:
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            os.close(terminal)
            os.waitpid(pid, 0)
        model.shutdown()
        stop_daemon(codex_home)
        await harness.close()
