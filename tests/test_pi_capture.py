# SPDX-License-Identifier: GPL-3.0-or-later
import json
from dataclasses import replace

import pytest

from termrecall import model, processes, protocol, state

BOOT = "123e4567-e89b-12d3-a456-426614174000"
SHELL = model.ProcessIdentity(BOOT, 11, 55)


def proc(root, pid, parent, group, tty=34816, fg=14, start=60):
    where = root / str(pid)
    where.mkdir(exist_ok=True)
    fields = ["S", parent, group, 11, tty, fg] + [0] * 13 + [start]
    (where / "stat").write_text(f"{pid} (job) " + " ".join(map(str, fields)))


def test_bridge_and_foreground_have_separate_peer_identities(tmp_path):
    proc(tmp_path, 11, 1, 11, start=55)
    proc(tmp_path, 12, 11, 12)
    proc(tmp_path, 14, 11, 14)
    children = tmp_path / "11/task/11/children"
    children.parent.mkdir(parents=True)
    children.write_text("12 14")
    assert processes.shell_child_matches(12, SHELL, BOOT, proc_root=tmp_path)
    assert processes.shell_child_matches(14, SHELL, BOOT, foreground=True, proc_root=tmp_path)
    assert not processes.shell_child_matches(12, SHELL, BOOT, foreground=True, proc_root=tmp_path)
    assert not processes.shell_child_matches(14, replace(SHELL, start_time=56), BOOT, proc_root=tmp_path)
    proc(tmp_path, 15, 11, 14)
    children.write_text("12 14 15")
    assert not processes.shell_child_matches(14, SHELL, BOOT, foreground=True, proc_root=tmp_path)
    assert not processes.shell_child_matches(15, SHELL, BOOT, foreground=True, proc_root=tmp_path)


def test_binding_switch_roundtrip_reconnect_and_prompt():
    initial = state.EngineState(model.Snapshot(1, 0, 0, ()), {}, 0)
    registration = protocol.RegisterRequest("shell-identifier-one", SHELL, "gnome-terminal", "/proj", 0)
    current, token = state.register_shell(initial, registration)
    start = protocol.EventRequest(protocol.Operation.COMMAND_STARTED, "shell-identifier-one", token, SHELL, 1, command_sequence=1, command="pi")
    current = state.apply_event(current, start)
    for sid in ("one", "two"):
        binding = model.PiBinding(sid, f"/tmp/{sid}.jsonl")
        event = protocol.PiSessionRequest("shell-identifier-one", 1, binding)
        assert protocol.decode_request(protocol.encode_request(event)) == event
        current = state.bind_pi_session(current, event)
    data = model.snapshot_to_dict(current.snapshot)
    assert model.snapshot_from_dict(data).shells[0].pi_binding == binding
    del data["shells"][0]["pi_binding"]
    assert model.snapshot_from_dict(data).shells[0].pi_binding is None
    current, token = state.register_shell(current, registration)
    assert current.snapshot.shells[0].pi_binding == binding
    current = state.apply_event(current, protocol.EventRequest(protocol.Operation.PROMPT_READY, "shell-identifier-one", token, SHELL, 2, cwd="/proj"))
    assert current.snapshot.shells[0].pi_binding is None
    with pytest.raises(ValueError):
        state.bind_pi_session(current, event)


def test_native_launch_requires_matching_header_and_configured_root(tmp_path):
    from termrecall.pi_capture import resolve_bound_pi
    path = tmp_path / ".pi/agent/sessions/old.jsonl"
    path.parent.mkdir(parents=True)
    binding = model.PiBinding("old", str(path))
    def write(sid):
        path.write_text(json.dumps({"type":"session", "id":sid, "cwd":str(tmp_path)})+"\n")
    write("old")
    assert resolve_bound_pi(binding, tmp_path) == ("pi", "--session", str(path))
    write("changed")
    assert resolve_bound_pi(binding, tmp_path) == ()
    outside = tmp_path / "elsewhere.jsonl"
    path.rename(outside)
    assert resolve_bound_pi(model.PiBinding("changed", str(outside)), tmp_path) == ()


def test_bound_launch_uses_exact_file_as_one_argument(tmp_path):
    from tests.test_recovery import RecordingAdapter
    from termrecall import recovery
    filename = tmp_path / ".pi/agent/sessions/older session.jsonl"
    filename.parent.mkdir(parents=True)
    filename.write_text(json.dumps({"type": "session", "id": "older", "cwd": str(tmp_path)}) + "\n")
    shell = model.ShellRecord("shell-identifier-one", SHELL, "gnome-terminal", str(tmp_path), 2,
        model.CommandRecord(1, "pi", "pi", model.CommandDisposition.REPLAYABLE, True), None,
        model.PiBinding("older", str(filename)))
    record = model.RecoveryRecord(1, "workspace", 2, 0,
        (model.RecoveryItemRecord("tab", shell, "previous_boot"),), (), ())
    adapter = RecordingAdapter()
    adapter.supports_native_argv = True
    for approved in (set(), {"tab"}):
        recovery.build_attempt(record, ["tab"], approved, adapter, lambda _: "pi", home=tmp_path)
        item, = adapter.items
        assert item.approved_command is None
        assert item.native_argv == (("pi", "--session", str(filename)) if approved else None)
