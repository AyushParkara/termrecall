# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installed Pi runtime against isolated session files, offline."""
import asyncio
import json
import os
import pty
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from textwrap import dedent

import pytest

from tests.conftest import SystemHarness
from termrecall.paths import read_boot_id
from termrecall.state import EngineState


@pytest.mark.asyncio
async def test_two_real_pi_jobs_in_same_cwd_switch_independently(tmp_path, monkeypatch):
    pi = shutil.which("pi")
    if not pi:
        pytest.skip("Pi is not installed")
    from termrecall.pi_capture import extension_path

    project = Path(__file__).resolve().parents[2]
    harness = SystemHarness(tmp_path)
    harness.server.current_boot_id = read_boot_id()
    cwd = tmp_path / "project with spaces"
    cwd.mkdir()
    helper = tmp_path / "nonblock"
    subprocess.run(["cc", str(project / "native/termrecall-nonblock.c"), "-o", str(helper)], check=True)
    bridge = tmp_path / "bridge"
    bridge.write_text(f"#!{sys.executable}\n" + dedent("""\
        import json
        import os
        import select

        from termrecall.bridge import Bridge, bridge_main

        process_frame = Bridge.process_frame

        def forward_after_shell_exit(self, frame):
            if json.loads(frame)["type"] == "explicit_exit":
                # Exercise the case where Bash exits before the bridge forwards its last event.
                pid_fd = os.pidfd_open(self.identity.pid)
                try:
                    if not select.select([pid_fd], [], [], 5)[0]:
                        raise RuntimeError("Bash did not exit after queuing its exit event")
                finally:
                    os.close(pid_fd)
            return process_frame(self, frame)

        Bridge.process_frame = forward_after_shell_exit
        bridge_main()
        """))
    bridge.chmod(0o700)
    rc = tmp_path / "bashrc"
    rc.write_text(f"source {shlex.quote(str(project / 'src/termrecall/data/bash/termrecall.bash'))}\n")
    agent = harness.home / ".pi/agent"
    store = agent / "sessions"
    store.mkdir(parents=True)
    paths = {}
    for sid in ("first", "second", "switched"):
        file = store / f"2026-01-01T00-00-00Z_{sid}.jsonl"
        file.write_text(json.dumps({"type": "session", "id": sid, "version": 3,
                                   "timestamp": "2026-01-01T00:00:00Z", "cwd": str(cwd)})+"\n")
        paths[sid] = file
    env = {
        "PATH": os.pathsep.join((str(Path(pi).parent), str(Path(shutil.which("node") or "/usr/bin/node").parent), "/usr/bin", "/bin")),
        "HOME": str(harness.home), "PI_CODING_AGENT_DIR": str(agent), "HISTFILE": "/dev/null",
        "PI_OFFLINE": "1", "PI_TELEMETRY": "0", "TERM": "dumb", "PS1": "fixture> ",
        "PYTHONPATH": str(project / "src"), "PYTHONDONTWRITEBYTECODE": "1",
        "GNOME_TERMINAL_SCREEN": "fixture", "TERMRECALL_SOCKET": str(harness.socket_path),
        "TERMRECALL_BRIDGE_PROGRAM": str(bridge), "TERMRECALL_NONBLOCK_PROGRAM": str(helper),
    }
    terminals = []
    async def wait_for(predicate):
        async with asyncio.timeout(15):
            while not predicate():
                await asyncio.sleep(.05)

    def observed():
        return {s.identity.pid: s.pi_binding.session_id if s.pi_binding else None
                for s in harness.server.state.snapshot.shells}

    await harness.start()
    try:
        for sid in ("first", "second"):
            pid, terminal = pty.fork()
            if pid == 0:
                os.chdir(cwd)
                os.execve("/bin/bash", ["bash", "--noprofile", "--rcfile", str(rc), "-i"], env)
            terminals.append((pid, terminal))
            await wait_for(lambda: pid in observed())
            argv = ["pi", "--offline", "-ne", "-e", str(extension_path()), "--mode", "rpc", "--session", str(paths[sid])]
            os.write(terminal, (shlex.join(argv)+"\n").encode())
            await wait_for(lambda: observed().get(pid) == sid)
        first, terminal = terminals[0]
        second, _ = terminals[1]
        os.write(terminal, (json.dumps({"type": "switch_session", "sessionPath": str(paths["switched"])})+"\n").encode())
        await wait_for(lambda: observed().get(first) == "switched")
        assert observed()[second] == "second"
        os.write(terminal, b'{"type":"clone"}\n')
        await wait_for(lambda: observed().get(first) not in {None, "switched"})
        fork_id = observed()[first]
        assert fork_id != observed()[second]
        os.write(terminal, b'{"type":"new_session"}\n')
        await wait_for(lambda: observed().get(first) not in {None, fork_id})
        os.write(terminal, (json.dumps({"type": "switch_session", "sessionPath": str(paths["switched"])})+"\n").encode())
        await wait_for(lambda: observed().get(first) == "switched")
        await harness.snapshot()
        checkpoint = harness.store.load_latest()
        assert time.time() - 30 <= checkpoint.captured_at <= time.time()
        assert {s.pi_binding.session_id for s in checkpoint.shells} == {"switched", "second"}
        await harness.close()
        harness = SystemHarness(tmp_path)
        harness.server.current_boot_id = read_boot_id()
        harness.server.state = harness.server.initial_state = EngineState(checkpoint, {}, checkpoint.generation)
        await harness.start()
        assert not harness.server.state.registrations
        os.write(terminal, (json.dumps({"type": "switch_session", "sessionPath": str(paths["first"])})+"\n").encode())
        await wait_for(lambda: observed().get(first) == "first")
        assert observed()[second] == "second"
        os.write(terminal, b"\x04")
        await wait_for(lambda: observed().get(first) is None)
        os.write(terminal, b"exit\n")
        await wait_for(lambda: any(s.identity.pid == first and s.termination for s in harness.server.state.snapshot.shells))
        # Launch the exact argv a restored GNOME tab would receive in a fresh PTY.
        # The resumed Pi must be visible to the next capture, then return to the
        # same shell and clear its native binding.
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
        extensions = agent / "extensions"
        extensions.mkdir()
        shutil.copyfile(extension_path(), extensions / "termrecall.js")
        native = ("pi", "--offline", "--mode", "rpc", "--session", str(paths["first"]))
        adapter = GnomeTerminalAdapter(lambda name: "/bin/true" if name == "gnome-terminal" else shutil.which(name))
        action, = adapter.plan((LaunchItem("reopened", cwd, None, native),))
        child = action.argv[action.argv.index("--") + 1:]
        reopened, terminal = pty.fork()
        if reopened == 0:
            os.chdir(harness.home)
            os.execvpe(child[0], child, env)
        terminals.append((reopened, terminal))
        await wait_for(lambda: observed().get(reopened) == "first")
        await harness.snapshot()
        new_shell = next(s for s in harness.store.load_latest().shells if s.identity.pid == reopened)
        assert new_shell.cwd == str(cwd) and new_shell.pi_binding.session_file == str(paths["first"])
        os.write(terminal, b"\x04")
        await wait_for(lambda: observed().get(reopened) is None)
        os.write(terminal, b"exit\n")
        await wait_for(lambda: any(s.identity.pid == reopened and s.termination
                                   for s in harness.server.state.snapshot.shells))
    finally:
        for pid, terminal in terminals:
            os.close(terminal)
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        await harness.close()
