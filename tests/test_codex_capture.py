# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import io
import json
import socket
import threading
from dataclasses import replace

import pytest

from termrecall import model, processes, protocol, state

BOOT = "123e4567-e89b-12d3-a456-426614174000"
SHELL = model.ProcessIdentity(BOOT, 11, 55)
THREAD = "01a21cac-c578-7c42-a5ad-f0da6efdcc88"
OTHER = "01a21cad-cc13-7711-b9fe-e9440f1ec63c"


def proc(root, pid, parent, group, tty=34816, fg=14, start=60, session=11, argv="job"):
    where = root / str(pid)
    where.mkdir(exist_ok=True)
    (where / "cmdline").write_bytes(argv.replace(" ", "\0").encode() + b"\0")
    fields = ["S", parent, group, session, tty, fg] + [0] * 13 + [start]
    (where / "stat").write_text(f"{pid} (job) " + " ".join(map(str, fields)))


def started(command="codex"):
    initial = state.EngineState(model.Snapshot(1, 0, 0, ()), {}, 0)
    registration = protocol.RegisterRequest("shell-identifier-one", SHELL, "gnome-terminal", "/proj", 0)
    current, token = state.register_shell(initial, registration)
    start = protocol.EventRequest(protocol.Operation.COMMAND_STARTED, "shell-identifier-one", token, SHELL, 1,
                                  command_sequence=1, command=command)
    return registration, state.apply_event(current, start), token


def binding(thread=THREAD):
    return model.CodexBinding(thread, f"/h/.codex/sessions/2026/11/27/rollout-2026-11-27T16-31-54-{thread}.jsonl")


# ---- peer identity -------------------------------------------------------

def tree(root, depth):
    """Bash 11 -> foreground codex 14 -> ... -> hook at the given depth."""
    proc(root, 11, 1, 11, start=55)
    proc(root, 14, 11, 14)
    children = root / "11/task/11/children"
    children.parent.mkdir(parents=True)
    children.write_text("14")
    parent = 14
    for pid in range(20, 20 + depth):
        proc(root, pid, parent, pid, tty=0, fg=-1, session=pid)  # hooks run in their own session
        parent = pid
    return parent


@pytest.mark.parametrize("depth", [0, 1, 2, 3])
def test_hook_peer_must_descend_from_the_foreground_agent(tmp_path, depth):
    peer = tree(tmp_path, depth)
    assert processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)


def test_hook_peer_rejects_deep_unrelated_background_and_reused_chains(tmp_path):
    peer = tree(tmp_path, 5)
    assert not processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)
    assert not processes.foreground_descendant_matches(999, SHELL, BOOT, proc_root=tmp_path)
    assert not processes.foreground_descendant_matches(peer, replace(SHELL, start_time=56), BOOT, proc_root=tmp_path)
    assert not processes.foreground_descendant_matches(peer, SHELL, "other-boot", proc_root=tmp_path)
    proc(tmp_path, 14, 11, 14, fg=99)  # codex is no longer the foreground job
    assert not processes.foreground_descendant_matches(20, SHELL, BOOT, proc_root=tmp_path)


def test_hook_peer_refuses_chains_through_the_shared_app_server_or_unreadable_argv(tmp_path):
    peer = tree(tmp_path, 3)
    assert processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)
    # The managed daemon is a child of the first tab and runs every tab's hooks.
    proc(tmp_path, 21, 20, 21, tty=0, fg=-1, session=21, argv="/x/codex app-server --listen unix:// --managed-daemon")
    assert not processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)
    proc(tmp_path, 21, 20, 21, tty=0, fg=-1, session=21, argv="/x/codex-app-server-tool --flag")
    assert processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)
    (tmp_path / "21/cmdline").unlink()
    assert not processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)
    (tmp_path / "21/cmdline").write_bytes(b"")
    assert not processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)


def test_hook_peer_rejects_shell_that_is_not_the_nearest_ancestor_of_a_foreground_job(tmp_path):
    peer = tree(tmp_path, 1)
    proc(tmp_path, 15, 11, 14)  # second member of the job: pipeline, ambiguous
    (tmp_path / "11/task/11/children").write_text("14 15")
    assert not processes.foreground_descendant_matches(peer, SHELL, BOOT, proc_root=tmp_path)


# ---- binding model and state ---------------------------------------------

def test_codex_binding_rejects_non_uuid_ids_and_unsafe_paths():
    good = binding()
    for bad_id in ("", "../x", "01a21cac", THREAD + "0", THREAD.upper() + " ", "a" * 200):
        with pytest.raises(ValueError):
            model.CodexBinding(bad_id, good.session_file)
    for bad_file in ("relative.jsonl", "/h/../etc/x.jsonl", "/h/rollout.json", "/h/a\nb.jsonl", ""):
        with pytest.raises(ValueError):
            model.CodexBinding(THREAD, bad_file)


def test_codex_frame_roundtrips_and_rejects_extra_fields():
    request = protocol.CodexSessionRequest("shell-identifier-one", 1, binding())
    assert protocol.decode_request(protocol.encode_request(request)) == request
    empty = protocol.CodexSessionRequest("shell-identifier-one", 1, None)
    assert protocol.decode_request(protocol.encode_request(empty)) == empty
    payload = json.loads(protocol.encode_request(request))
    for bad in (
        {**payload, "extra": 1},
        {**payload, "binding": {**payload["binding"], "extra": 1}},
        {**payload, "binding": {"session_id": "nope", "session_file": payload["binding"]["session_file"]}},
        {**payload, "command_sequence": 0},
    ):
        with pytest.raises(ValueError):
            protocol.decode_request(json.dumps(bad).encode() + b"\n")


def test_codex_binding_switches_roundtrips_reconnects_and_clears():
    registration, current, token = started()
    for thread in (THREAD, OTHER):
        event = protocol.CodexSessionRequest("shell-identifier-one", 1, binding(thread))
        current = state.bind_codex_session(current, event)
    shell = current.snapshot.shells[0]
    assert shell.codex_binding == binding(OTHER) and shell.pi_binding is None
    data = model.snapshot_to_dict(current.snapshot)
    assert model.snapshot_from_dict(data).shells[0].codex_binding == binding(OTHER)
    del data["shells"][0]["codex_binding"]
    assert model.snapshot_from_dict(data).shells[0].codex_binding is None
    current, token = state.register_shell(current, registration)
    assert current.snapshot.shells[0].codex_binding == binding(OTHER)
    current = state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-one", 1, None))
    assert current.snapshot.shells[0].codex_binding is None
    current = state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-one", 1, binding()))
    current = state.apply_event(current, protocol.EventRequest(
        protocol.Operation.PROMPT_READY, "shell-identifier-one", token, SHELL, 2, cwd="/proj"))
    assert current.snapshot.shells[0].codex_binding is None
    with pytest.raises(ValueError):
        state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-one", 1, binding()))


@pytest.mark.parametrize("command", ["pi", "echo codex", "codexx", "claude"])
def test_only_a_foreground_codex_command_accepts_a_codex_binding(command):
    _, current, _ = started(command)
    with pytest.raises(ValueError):
        state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-one", 1, binding()))


def test_stale_command_sequence_and_unknown_shell_are_rejected():
    _, current, _ = started()
    with pytest.raises(ValueError):
        state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-one", 2, binding()))
    with pytest.raises(ValueError):
        state.bind_codex_session(current, protocol.CodexSessionRequest("shell-identifier-two", 1, binding()))


def test_shell_cannot_hold_both_agent_bindings_or_an_idle_codex_binding():
    _, current, _ = started()
    shell = current.snapshot.shells[0]
    with pytest.raises(ValueError):
        replace(shell, codex_binding=binding(), pi_binding=model.PiBinding("x", "/tmp/x.jsonl"))
    with pytest.raises(ValueError):
        replace(shell, command=None, codex_binding=binding())


# ---- native resume ---------------------------------------------------------

def rollout(tmp_path, thread=THREAD, cwd=None, sub="sessions/2026/11/27"):
    path = tmp_path / ".codex" / sub / f"rollout-2026-11-27T16-31-54-{thread}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    cwd = cwd or tmp_path
    path.write_text(json.dumps({"type": "session_meta", "payload": {"id": thread, "cwd": str(cwd)}}) + "\n")
    return path


def test_native_launch_requires_matching_header_and_active_root(tmp_path):
    from termrecall.codex_capture import resolve_bound_codex
    path = rollout(tmp_path)
    bound = model.CodexBinding(THREAD, str(path))
    assert resolve_bound_codex(bound, tmp_path) == ("codex", "resume", THREAD)
    assert resolve_bound_codex(None, tmp_path) == ()
    path.write_text(json.dumps({"type": "session_meta", "payload": {"id": OTHER, "cwd": str(tmp_path)}}) + "\n")
    assert resolve_bound_codex(bound, tmp_path) == ()
    path.write_text("not json\n")
    assert resolve_bound_codex(bound, tmp_path) == ()
    path.write_text(json.dumps({"type": "session_meta", "payload": {"id": THREAD, "cwd": "relative"}}) + "\n")
    assert resolve_bound_codex(bound, tmp_path) == ()


def test_archived_outside_root_and_symlinked_rollouts_are_not_resumed(tmp_path):
    from termrecall.codex_capture import resolve_bound_codex
    archived = rollout(tmp_path, sub="archived_sessions")
    assert resolve_bound_codex(model.CodexBinding(THREAD, str(archived)), tmp_path) == ()
    elsewhere = tmp_path / "elsewhere" / archived.name
    elsewhere.parent.mkdir()
    elsewhere.write_text(archived.read_text())
    assert resolve_bound_codex(model.CodexBinding(THREAD, str(elsewhere)), tmp_path) == ()
    active = rollout(tmp_path)
    link = active.parent / f"rollout-2026-11-27T16-31-55-{THREAD}.jsonl"
    link.symlink_to(elsewhere)
    assert resolve_bound_codex(model.CodexBinding(THREAD, str(link)), tmp_path) == ()
    wrong_name = active.parent / "rollout-other.jsonl"
    wrong_name.write_text(active.read_text())
    assert resolve_bound_codex(model.CodexBinding(THREAD, str(wrong_name)), tmp_path) == ()


def test_configured_codex_home_is_the_root(tmp_path, monkeypatch):
    from termrecall.codex_capture import resolve_bound_codex
    custom = tmp_path / "custom-home"
    path = custom / "sessions/2026/11/27" / f"rollout-2026-11-27T16-31-54-{THREAD}.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"type": "session_meta", "payload": {"id": THREAD, "cwd": str(tmp_path)}}) + "\n")
    bound = model.CodexBinding(THREAD, str(path))
    assert resolve_bound_codex(bound, tmp_path) == ()
    assert resolve_bound_codex(bound, tmp_path, {"CODEX_HOME": str(custom)}) == (
        "env", f"CODEX_HOME={custom}", "codex", "resume", THREAD)


def test_bound_launch_carries_an_id_not_executable_text(tmp_path):
    from tests.test_recovery import RecordingAdapter
    from termrecall import recovery
    path = rollout(tmp_path)
    shell = model.ShellRecord("shell-identifier-one", SHELL, "gnome-terminal", str(tmp_path), 2,
        model.CommandRecord(1, "codex", "codex", model.CommandDisposition.REPLAYABLE, True), None,
        codex_binding=model.CodexBinding(THREAD, str(path)))
    record = model.RecoveryRecord(1, "workspace", 2, 0,
        (model.RecoveryItemRecord("tab", shell, "previous_boot"),), (), ())
    adapter = RecordingAdapter()
    adapter.supports_native_argv = True
    for approved in (set(), {"tab"}):
        recovery.build_attempt(record, ["tab"], approved, adapter, lambda _: "codex", home=tmp_path)
        item, = adapter.items
        assert item.approved_command is None
        assert item.native_argv == (("codex", "resume", THREAD) if approved else None)


# ---- reporter --------------------------------------------------------------

def load_reporter():
    from termrecall.codex_capture import hook_path
    spec = importlib.util.spec_from_file_location("termrecall_codex_hook", hook_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Service:
    """Records frames and acknowledges them the way the real server does."""

    def __init__(self, path, ack=True):
        self.frames, self.ack = [], ack
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(path))
        self.server.listen(8)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                if not raw.endswith(b"\n"):
                    continue
                frame = json.loads(raw)
                self.frames.append(frame)
                if self.ack:
                    conn.sendall(json.dumps({"ok": True, "response": "event", "sequence": frame["command_sequence"]}).encode() + b"\n")

    def close(self):
        self.server.close()


def hook_payload(**overrides):
    payload = {"session_id": THREAD, "transcript_path": binding().session_file, "cwd": "/proj",
               "hook_event_name": "SessionStart", "model": "m", "permission_mode": "default", "source": "startup"}
    payload.update(overrides)
    return json.dumps(payload)


@pytest.fixture
def service(tmp_path):
    svc = Service(tmp_path / "s.sock")
    yield svc
    svc.close()


def run_reporter(service, tmp_path, stdin, **env):
    reporter = load_reporter()
    environment = {"TERMRECALL_SHELL_ID": "shell-identifier-one", "TERMRECALL_ACTIVE_COMMAND": "1",
                   "TERMRECALL_SOCKET": str(tmp_path / "s.sock")}
    environment.update(env)
    out = io.StringIO()
    code = reporter.main(io.StringIO(stdin), environment, out)
    return code, out.getvalue()


@pytest.mark.parametrize("source", ["startup", "resume", "fork", "clear"])
def test_reporter_sends_exact_frame_for_every_start_source(service, tmp_path, source):
    code, out = run_reporter(service, tmp_path, hook_payload(source=source))
    assert (code, out) == (0, "")
    assert service.frames == [{"schema_version": 1, "operation": "codex_session", "shell_id": "shell-identifier-one",
                               "command_sequence": 1,
                               "binding": {"session_id": THREAD, "session_file": binding().session_file}}]
    assert protocol.decode_request(json.dumps(service.frames[0]).encode() + b"\n") == protocol.CodexSessionRequest(
        "shell-identifier-one", 1, binding())


def test_reporter_without_transcript_clears_the_binding(service, tmp_path):
    run_reporter(service, tmp_path, hook_payload(transcript_path=None))
    assert service.frames[0]["binding"] is None


@pytest.mark.parametrize("stdin", [
    "", "not json", "[]", hook_payload(hook_event_name="Stop"), hook_payload(source="compact"), hook_payload(source=3),
    hook_payload(session_id="nope"), hook_payload(session_id=7), hook_payload(transcript_path=3),
    hook_payload(transcript_path="relative.jsonl"), "x" * 70_000,
])
def test_reporter_ignores_unrecognised_or_oversized_hooks(service, tmp_path, stdin):
    assert run_reporter(service, tmp_path, stdin) == (0, "")
    assert service.frames == []


@pytest.mark.parametrize("env", [
    {"TERMRECALL_SHELL_ID": ""}, {"TERMRECALL_ACTIVE_COMMAND": "0"}, {"TERMRECALL_ACTIVE_COMMAND": "x"},
    {"TERMRECALL_ACTIVE_COMMAND": "1.5"}, {"TERMRECALL_SOCKET": ""},
])
def test_reporter_is_inert_outside_a_captured_tab(service, tmp_path, env):
    environment = {"XDG_RUNTIME_DIR": ""} if env.get("TERMRECALL_SOCKET") == "" else {}
    assert run_reporter(service, tmp_path, hook_payload(), **env, **environment) == (0, "")
    assert service.frames == []


def test_reporter_never_blocks_codex_when_service_is_absent_or_silent(tmp_path):
    reporter = load_reporter()
    environment = {"TERMRECALL_SHELL_ID": "shell-identifier-one", "TERMRECALL_ACTIVE_COMMAND": "1",
                   "TERMRECALL_SOCKET": str(tmp_path / "missing.sock")}
    assert reporter.main(io.StringIO(hook_payload()), environment, io.StringIO()) == 0
    silent = Service(tmp_path / "silent.sock", ack=False)
    try:
        environment["TERMRECALL_SOCKET"] = str(tmp_path / "silent.sock")
        assert reporter.main(io.StringIO(hook_payload()), environment, io.StringIO()) == 0
    finally:
        silent.close()
    assert silent.frames  # it tried, then gave up without raising


def test_reporter_retries_until_the_pre_exec_event_has_been_delivered(tmp_path):
    reporter = load_reporter()
    attempts = []
    class Late(Service):
        def run(self):
            while True:
                try:
                    conn, _ = self.server.accept()
                except OSError:
                    return
                with conn:
                    raw = conn.recv(4096)
                    attempts.append(raw)
                    if len(attempts) >= 2:
                        frame = json.loads(raw)
                        conn.sendall(json.dumps({"ok": False, "error": "x"}).encode() + b"\n" if len(attempts) == 2
                                     else json.dumps({"ok": True, "response": "event", "sequence": frame["command_sequence"]}).encode() + b"\n")
    late = Late(tmp_path / "late.sock")
    try:
        environment = {"TERMRECALL_SHELL_ID": "shell-identifier-one", "TERMRECALL_ACTIVE_COMMAND": "1",
                       "TERMRECALL_SOCKET": str(tmp_path / "late.sock")}
        assert reporter.main(io.StringIO(hook_payload()), environment, io.StringIO()) == 0
    finally:
        late.close()
    assert len(attempts) == 3


def test_hook_command_is_a_shell_safe_interpreter_and_script():
    import shlex
    import sys
    from termrecall.codex_capture import hook_command, hook_path
    assert shlex.split(hook_command()) == [sys.executable, str(hook_path())]
    assert hook_path().is_file()


def test_cli_prints_the_hook_command_and_the_script_is_packaged():
    from termrecall import cli
    from termrecall.codex_capture import hook_command
    out = io.StringIO()
    assert cli.run(["codex-hook-command"], io.StringIO(), out, io.StringIO()) == 0
    assert out.getvalue() == hook_command() + "\n"
    import tomllib
    from pathlib import Path
    data = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert "data/codex/*.py" in data["tool"]["setuptools"]["package-data"]["termrecall"]
