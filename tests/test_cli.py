# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

import pytest

from termrecall import cli
from termrecall.model import OutcomeKind, RestorationLevel
from termrecall.protocol import (
    DiscardRequest,
    DiscardResponse,
    ErrorCode,
    ErrorResponse,
    OutcomeView,
    ProtocolError,
    RecoveryItemView,
    RestoreExecuteRequest,
    RestoreListRequest,
    RestoreListResponse,
    RestoreOptionView,
    RestoreOptionsRequest,
    RestoreOptionsResponse,
    RestoreResultResponse,
    RestoreRetryRequest,
    SafeExternalText,
    SnapshotResponse,
    StatusResponse,
)


class TTYInput(io.StringIO):
    def isatty(self) -> bool:
        return True


class NonTTYInput(io.StringIO):
    def isatty(self) -> bool:
        return False


class FakeClient:
    def __init__(self, responses: list[object]) -> None:
        self.responses = responses
        self.requests: list[object] = []

    def request(self, request: object) -> object:
        self.requests.append(request)
        return self.responses.pop(0)


def streams(stdin: str = "") -> tuple[TTYInput, io.StringIO, io.StringIO]:
    return TTYInput(stdin), io.StringIO(), io.StringIO()


def test_production_server_creates_default_fresh_xdg_state_hierarchy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    runtime = tmp_path / "run" / "termrecall"
    paths = cli.resolve_paths(
        {"XDG_RUNTIME_DIR": str(tmp_path / "run")},
        os.getuid(),
        home,
    )

    server = cli._production_server(paths)

    try:
        assert paths.state_dir.is_dir()
        assert stat.S_IMODE((home / ".local").stat().st_mode) == 0o700
        assert stat.S_IMODE((home / ".local" / "state").stat().st_mode) == 0o700
        assert stat.S_IMODE(paths.state_dir.stat().st_mode) == 0o700
        assert server.socket_path == runtime / "service.sock"
    finally:
        server.store.close()


def test_production_server_creates_fresh_explicit_xdg_state_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    user_root = tmp_path / "user-owned"
    user_root.mkdir(mode=0o700)
    explicit = user_root / "private-state"
    paths = cli.resolve_paths(
        {
            "XDG_RUNTIME_DIR": str(tmp_path / "run"),
            "XDG_STATE_HOME": str(explicit),
        },
        os.getuid(),
        home,
    )

    server = cli._production_server(paths)

    try:
        assert paths.state_dir.is_dir()
        assert stat.S_IMODE(explicit.stat().st_mode) == 0o700
        assert stat.S_IMODE(paths.state_dir.stat().st_mode) == 0o700
    finally:
        server.store.close()


def test_production_server_rejects_symlinked_state_ancestor_without_touching_external(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    external = tmp_path / "external"
    external.mkdir(mode=0o700)
    marker = external / "operator-owned"
    marker.write_text("untouched", encoding="utf-8")
    (home / ".local").symlink_to(external, target_is_directory=True)
    paths = cli.resolve_paths(
        {"XDG_RUNTIME_DIR": str(tmp_path / "run")},
        os.getuid(),
        home,
    )

    with pytest.raises(RuntimeError, match="ancestor"):
        cli._production_server(paths, state_root=home)

    assert marker.read_text(encoding="utf-8") == "untouched"
    assert not (external / "state").exists()


@pytest.mark.parametrize("command", ["status", "snapshot", "list", "restore", "discard", "doctor"])
def test_required_command_parses(command: str) -> None:
    argv = [command] + (["workspace-a"] if command == "discard" else [])
    assert cli.build_parser().parse_args(argv).command == command


@pytest.mark.parametrize("command", ["setup", "autostart", "uninstall"])
def test_lifecycle_command_parses(command: str) -> None:
    argv = {"setup": ["setup"], "autostart": ["autostart", "enable"], "uninstall": ["uninstall", "--yes"]}[command]
    assert cli.build_parser().parse_args(argv).command == command


def test_lifecycle_commands_dispatch_before_service_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from termrecall import installer
    from termrecall.installer_contract import LifecycleExit, resolve_lifecycle_paths

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    paths = resolve_lifecycle_paths({}, home)
    monkeypatch.setattr(installer, "_lifecycle_paths", lambda: paths)
    monkeypatch.setattr(cli, "_service_client", lambda: pytest.fail("service client must not be constructed for lifecycle commands"))
    # no installed manifest -> REFUSED, but the service client was never constructed
    stdin, stdout, stderr = streams()
    assert cli.run(["setup", "--bash", "enable"], stdin, stdout, stderr) == int(LifecycleExit.REFUSED)
    assert cli.run(["autostart", "enable"], stdin, stdout, stderr) == int(LifecycleExit.REFUSED)
    assert cli.run(["uninstall", "--yes"], stdin, stdout, stderr) == int(LifecycleExit.REFUSED)


def test_status_reports_degradation_and_warning_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([StatusResponse(True, 2, 5, 3, True, True, SafeExternalText.catalog("details unavailable"), 1, (SafeExternalText.catalog("process_unknown"),))])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams()
    assert cli.run(["status"], stdin, stdout, stderr) == 1
    assert "registered shells: 2" in stdout.getvalue()
    assert "dirty/durable generation: 5/3" in stdout.getvalue()
    assert "process_unknown" in stdout.getvalue()
    assert "details unavailable" in stdout.getvalue()


def test_snapshot_waits_for_durable_response(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([SnapshotResponse(9)])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams()
    assert cli.run(["snapshot"], stdin, stdout, stderr) == 0
    assert "durable generation 9" in stdout.getvalue()


def items() -> tuple[RecoveryItemView, ...]:
    return (
        RecoveryItemView("item-a", "shell-a", SafeExternalText.catalog("previous_boot"), RestorationLevel.RECONSTRUCTED, "/srv/a", None, type("Display", (), {"value": "python app.py"})(), True),
        RecoveryItemView("item-b", "shell-b", SafeExternalText.catalog("same_boot_dead"), RestorationLevel.PARTIAL, "/home/u", SafeExternalText.catalog("details unavailable"), None, False),
    )


def test_list_shows_levels_metadata_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams()
    assert cli.run(["list"], stdin, stdout, stderr) == 0
    output = stdout.getvalue()
    assert "workspace-a" in output and "RECONSTRUCTED" in output and "PARTIAL" in output
    assert "python app.py" in output and "directory warning: details unavailable" in output


def test_restore_approval_sends_only_ids_never_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    result = RestoreResultResponse("workspace-a", "attempt-a", (), ())
    client = FakeClient([RestoreListResponse("workspace-a", items(), ()), result])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("1\ny\ny\n")
    assert cli.run(["restore", "--backend", "capture"], stdin, stdout, stderr) == 0
    request = client.requests[-1]
    assert request == RestoreExecuteRequest("workspace-a", ("item-a",), ("item-a",))
    assert "python app.py" not in repr(request)


def test_restore_eof_in_command_approval_cancels_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("1\n")
    assert cli.run(["restore", "--backend", "capture"], stdin, stdout, stderr) == cli.EXIT_REFUSED
    assert client.requests == [RestoreListRequest()]


def test_non_tty_cannot_drive_interactive_item_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin = NonTTYInput("1\ny\n")
    stdout, stderr = io.StringIO(), io.StringIO()
    assert cli.run(["restore", "--directory-only"], stdin, stdout, stderr) == 2
    assert client.requests == [RestoreListRequest()]
    assert "interactive terminal" in stderr.getvalue()


@pytest.mark.parametrize("argv", [["restore", "--all"], ["restore", "--retry", "attempt-a"]])
def test_non_tty_cannot_approve_replayable_commands_or_send_restore_request(
    monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    responses: list[object] = [RestoreListResponse("workspace-a", items(), ())]
    if "--retry" in argv:
        responses.append(RestoreListResponse("workspace-a", (items()[0],), ()))
    client = FakeClient(responses)
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin = NonTTYInput("y\n")
    stdout, stderr = io.StringIO(), io.StringIO()
    assert cli.run(argv, stdin, stdout, stderr) == 2
    expected_count = 2 if "--retry" in argv else 1
    assert len(client.requests) == expected_count
    assert not any(isinstance(request, (RestoreExecuteRequest, RestoreRetryRequest)) for request in client.requests)
    assert "interactive terminal" in stderr.getvalue()


def test_directory_only_never_prompts_for_command(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ()), RestoreResultResponse("workspace-a", "attempt-a", (), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin = NonTTYInput("y\n")
    stdout, stderr = io.StringIO(), io.StringIO()
    assert cli.run(["restore", "--all", "--directory-only"], stdin, stdout, stderr) == 0
    assert client.requests[-1] == RestoreExecuteRequest("workspace-a", ("item-a", "item-b"), ())


def test_discard_requires_exact_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("yes\n")
    assert cli.run(["discard", "workspace-a"], stdin, stdout, stderr) == 2
    assert len(client.requests) == 1
    assert "2 recovery items" in stdout.getvalue()


def test_discard_yes_sends_exact_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ()), DiscardResponse("workspace-a", True)])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams()
    assert cli.run(["discard", "workspace-a", "--yes"], stdin, stdout, stderr) == 0
    assert client.requests[-1] == DiscardRequest("workspace-a", True)


def test_no_recovery_and_service_error_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse(None, (), ()), ErrorResponse(ProtocolError(ErrorCode.PERSISTENCE_FAILED, "recovery state was not saved"))])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams()
    assert cli.run(["list"], stdin, stdout, stderr) == 1
    assert cli.run(["snapshot"], stdin, stdout, stderr) == 3


def test_retry_uses_fresh_id_only_approvals(monkeypatch: pytest.MonkeyPatch) -> None:
    retry_items = (items()[0],)
    client = FakeClient([
        RestoreListResponse("workspace-a", items(), ()),
        RestoreListResponse("workspace-a", retry_items, ()),
        RestoreResultResponse("workspace-a", "attempt-b", (), ()),
    ])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("y\ny\n")
    assert cli.run(["restore", "--retry", "attempt-a"], stdin, stdout, stderr) == 0
    assert client.requests[1] == RestoreListRequest("workspace-a", "attempt-a")
    request = client.requests[-1]
    assert request.workspace_id == "workspace-a"
    assert request.attempt_id == "attempt-a"
    assert request.approved_item_ids == ("item-a",)
    assert "python app.py" not in repr(request)


def test_retry_never_shows_or_approves_item_outside_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    unrelated = items()[0]
    retryable = RecoveryItemView(
        "item-b",
        "shell-b",
        SafeExternalText.catalog("same_boot_dead"),
        RestorationLevel.RECONSTRUCTED,
        "/srv/b",
        None,
        type("Display", (), {"value": "make serve"})(),
        True,
    )
    client = FakeClient([
        RestoreListResponse("workspace-a", (unrelated, retryable), ()),
        RestoreListResponse("workspace-a", (retryable,), ()),
        RestoreResultResponse("workspace-a", "attempt-b", (), ()),
    ])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("y\ny\n")
    assert cli.run(["restore", "--retry", "attempt-a"], stdin, stdout, stderr) == 0
    assert "python app.py" not in stdout.getvalue()
    assert "make serve" in stdout.getvalue()
    assert client.requests[-1].approved_item_ids == ("item-b",)
    assert "make serve" not in repr(client.requests[-1])


def test_unsupported_adapter_has_required_message(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ()), ErrorResponse(ProtocolError(ErrorCode.ADAPTER_UNAVAILABLE, "terminal adapter unavailable"))])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("y\n")
    assert cli.run(["restore", "--all", "--directory-only"], stdin, stdout, stderr) == 3
    assert "only GNOME Terminal is supported" in stderr.getvalue()


def test_usage_error_is_written_to_supplied_stderr() -> None:
    stdin, stdout, stderr = streams()
    assert cli.run(["restore", "--all", "--retry", "attempt-a"], stdin, stdout, stderr) == 2
    assert "not allowed" in stderr.getvalue()


def test_ctrl_c_is_refused_without_request(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient([RestoreListResponse("workspace-a", items(), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    class Interrupt(io.StringIO):
        def readline(self, *args: object) -> str:
            raise KeyboardInterrupt
    assert cli.run(["restore", "--backend", "capture"], Interrupt(), io.StringIO(), io.StringIO()) == 2
    assert len(client.requests) == 1


# ---------------------------------------------------------------------------
# Resume-aware restore UI (real resume command + summary + multi-session picker)
# ---------------------------------------------------------------------------

def _codex_item(item_id: str = "item-c", cwd: str = "/srv/codex", *,
    resume_command: str = "codex resume --last", resume_summary: str = "", resume_session_count: int = 1,
) -> RecoveryItemView:
    """A recovery item whose stored command is a resume-capable tool (codex).

    Carries the server-resolved resume fields (what _recovery_view produces)
    so the UI reads them directly rather than recomputing client-side.
    """
    display = type("Display", (), {"value": "codex"})()
    return RecoveryItemView(item_id, "shell-c", SafeExternalText.catalog("previous_boot"), RestorationLevel.RECONSTRUCTED, cwd, None, display, True, resume_command, resume_summary, resume_session_count)


def test_show_item_displays_resume_command_not_restart_warning() -> None:
    # The server pre-resolves resume_command + summary; the UI just displays them.
    item = _codex_item(resume_command="codex resume abc-123", resume_summary="fix the login bug", resume_session_count=1)
    stdout = io.StringIO()
    cli._show_item(item, stdout)
    out = stdout.getvalue()
    assert "will resume: codex resume abc-123" in out
    assert "session summary: fix the login bug" in out
    assert "sessions in this directory: 1" in out
    assert "would be restarted, not resumed" not in out


def test_show_item_falls_back_to_replay_warning_for_plain_commands() -> None:
    # A plain (non-resume) command: server leaves resume_command empty.
    display = type("Display", (), {"value": "python app.py"})()
    item = RecoveryItemView("item-d", "shell-d", SafeExternalText.catalog("previous_boot"), RestorationLevel.RECONSTRUCTED, "/srv", None, display, True, "", "", 0)
    stdout = io.StringIO()
    cli._show_item(item, stdout)
    out = stdout.getvalue()
    assert "active command: python app.py" in out
    assert "would be restarted, not resumed" in out


def test_bare_restore_does_not_construct_service_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bare restore uses the smart timestamp path and needs no server."""
    called = False

    def fail_client():
        nonlocal called
        called = True
        raise AssertionError("bare restore contacted the background server")

    monkeypatch.setattr(cli, "_service_client", fail_client)
    monkeypatch.setattr("termrecall.smart_restore.candidates_from_timestamp", lambda home: [])
    stdin, stdout, stderr = streams()
    assert cli.run(["restore"], stdin, stdout, stderr) == 1
    assert called is False
    assert "No sessions found" in stdout.getvalue()


def test_picker_keeps_matches_after_an_invalid_selection(tmp_path: Path) -> None:
    from termrecall.backends import RestoreCandidate
    from termrecall.smart_restore import select_candidates

    rows = [
        RestoreCandidate(
            name, "pi", name, str(tmp_path), summary, "", "", "", "timestamp",
        )
        for name, summary in (("one", "pagination work"), ("two", "search performance"))
    ]
    stdin, stdout, stderr = streams("pagination\n2\n1\n")

    assert select_candidates(rows, stdin, stdout, stderr) == rows[:1]
    assert "Selection must use distinct numbers from 1 to 1." in stderr.getvalue()
    assert "Filter · pagination" in stdout.getvalue()


def test_history_confirmation_preserves_long_directory_and_full_session_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from termrecall import smart_restore
    from termrecall.backends import RestoreCandidate

    directory = tmp_path / ("a" * 120) / ("b" * 120) / "project-end"
    directory.mkdir(parents=True)
    session_id = "session-" + "c" * 112
    candidate = RestoreCandidate(
        "one", "codex", session_id, str(directory), "", "", "",
        "codex resume " + session_id, "timestamp",
    )
    monkeypatch.setattr(smart_restore, "candidates_from_timestamp", lambda home: [candidate])
    stdin, stdout, stderr = streams("1\nn\n")

    assert smart_restore.run_smart_restore(stdin, stdout, stderr) == cli.EXIT_REFUSED
    preview = stdout.getvalue().split("Open 1 tab?", 1)[1]
    assert session_id in preview
    assert str(directory) in preview


@pytest.mark.parametrize("answer", ["", "\n", "no\n", "maybe\n"])
def test_bare_history_requires_an_explicit_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    from termrecall import smart_restore
    from termrecall.backends import RestoreCandidate

    candidate = RestoreCandidate(
        "pi-one", "pi", "session-one", str(tmp_path), "", "", "",
        "pi --session session-one", "timestamp",
    )
    monkeypatch.setattr(smart_restore, "candidates_from_timestamp", lambda home: [candidate])
    monkeypatch.setattr(smart_restore, "detect_adapter", lambda: "gnome-terminal")

    def unexpected_adapter(name):
        pytest.fail(f"restore was not approved for {name}")

    monkeypatch.setattr(smart_restore, "create_adapter", unexpected_adapter)
    stdin, stdout, stderr = streams(f"1\n{answer}")
    assert smart_restore.run_smart_restore(stdin, stdout, stderr) == cli.EXIT_REFUSED
    assert "session-one" in stdout.getvalue()


def test_timestamp_picker_bypasses_service_without_runtime_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from termrecall import smart_restore

    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    monkeypatch.setattr(smart_restore, "candidates_from_timestamp", lambda home: [])
    stdin, stdout, stderr = streams()
    assert cli.run(["restore", "--backend", "timestamp"], stdin, stdout, stderr) == cli.EXIT_WARNING
    assert "No sessions found" in stdout.getvalue()


@pytest.mark.asyncio
async def test_login_chooser_waits_for_terminal_activation_and_opens_once(monkeypatch):
    events = []

    class Process:
        def __init__(self, name):
            self.name = name

        async def wait(self):
            events.append(("ready", self.name))
            return 0

    async def start(*args, **kwargs):
        events.append(("start", Path(args[0]).name))
        return Process(Path(args[0]).name)

    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(cli.asyncio, "create_subprocess_exec", start)
    await cli._production_chooser(RestoreListResponse(None, (), ()))

    assert events == [
        ("start", "gdbus"), ("ready", "gdbus"),
        ("start", "gnome-terminal"), ("ready", "gnome-terminal"),
    ]


def test_bare_restore_offers_captured_workspace_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from termrecall import smart_restore

    item = RecoveryItemView(
        "item-one", "shell-one", SafeExternalText.catalog("previous_boot"),
        RestorationLevel.PARTIAL, str(tmp_path), None, None, False,
    )
    client = FakeClient([
        RestoreListResponse("workspace-one", (item,), ()),
        RestoreResultResponse("workspace-one", "attempt-one", (), ()),
    ])
    monkeypatch.setattr(cli, "_capture_socket_available", lambda: True, raising=False)
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    monkeypatch.setattr(smart_restore, "candidates_from_timestamp", lambda home: [])
    stdin, stdout, stderr = streams("1\n1\ny\n")
    assert cli.run(["restore"], stdin, stdout, stderr) == cli.EXIT_OK
    assert "Captured workspace" in stdout.getvalue()
    assert client.requests == [
        RestoreListRequest(), RestoreExecuteRequest("workspace-one", ("item-one",), ())
    ]


@pytest.mark.parametrize("confirmation", ["y\n", "", "n\n"])
def test_capture_preview_uses_the_exact_older_server_choice_before_launch(
    monkeypatch: pytest.MonkeyPatch, confirmation: str,
) -> None:
    from dataclasses import replace

    command, idle = items()
    agent = replace(command, item_id="item-codex", replay_display=None, replay_eligible=False, agent_tool="codex")
    old_id = "01a014ef-679a-7e53-9129-decaba380001"
    old_token = "a" * 32
    client = FakeClient([
        RestoreListResponse("workspace-a", (agent, idle, command), ()),
        RestoreOptionsResponse("codex", agent.directory, (
            RestoreOptionView("b" * 32, "01a014ef-679a-7e53-9129-decaba380002", "Recent almost-matching ID", ""),
        ), 12),
        RestoreOptionsResponse("codex", agent.directory, (
            RestoreOptionView(old_token, old_id, "Older exact conversation", ""),
        )),
        RestoreResultResponse("workspace-a", "attempt-a", (), ()),
    ])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    monkeypatch.setattr("termrecall.resume_selection.resume_options", lambda *_: pytest.fail("CLI opened its catalog"))
    monkeypatch.setenv("CODEX_HOME", "/cli-specific-home")
    stdin, stdout, stderr = streams(f"1,2,3\nn\n1\ny\n{confirmation}")
    expected = cli.EXIT_OK if confirmation == "y\n" else cli.EXIT_REFUSED

    assert cli.run(["restore", "--backend", "capture"], stdin, stdout, stderr) == expected
    output = stdout.getvalue()
    assert "Older exact conversation" in output
    preview = output.split("Open 3 tabs?", 1)[1]
    assert f"Resume codex {old_id}" in preview
    assert "Open directory only" in preview
    assert "Restart command python app.py" in preview
    assert client.requests[:3] == [
        RestoreListRequest(),
        RestoreOptionsRequest("workspace-a", "item-codex"),
        RestoreOptionsRequest("workspace-a", "item-codex", 12),
    ]
    if expected == cli.EXIT_OK:
        assert client.requests[3:] == [RestoreExecuteRequest(
            "workspace-a", ("item-codex", "item-b", "item-a"), ("item-codex", "item-a"),
            (("item-codex", old_token),),
        )]
    else:
        assert len(client.requests) == 3


@pytest.mark.parametrize("answer", ["", "q\n"])
def test_capture_cancel_at_manual_picker_revokes_all_selected_tabs(
    monkeypatch: pytest.MonkeyPatch, answer: str,
) -> None:
    from dataclasses import replace

    command, idle = items()
    agent = replace(command, replay_display=None, replay_eligible=False, agent_tool="codex")
    client = FakeClient([
        RestoreListResponse("workspace-a", (agent, idle), ()),
        RestoreOptionsResponse("codex", agent.directory, (
            RestoreOptionView("a" * 32, "session-one", "Older exact conversation", ""),
        )),
    ])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    monkeypatch.setattr("termrecall.resume_selection.resume_options", lambda *_: pytest.fail("CLI opened its catalog"))
    stdin, stdout, stderr = streams(f"1,2\n{answer}")
    assert cli.run(["restore", "--backend", "capture"], stdin, stdout, stderr) == cli.EXIT_REFUSED
    assert client.requests == [RestoreListRequest(), RestoreOptionsRequest("workspace-a", "item-a")]


def test_capture_explains_how_to_retry_an_unconfirmed_tab(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace

    item = replace(items()[0], launch_uncertain=True, uncertain_attempt_id="interrupted-attempt")
    client = FakeClient([RestoreListResponse("workspace-a", (item,), ())])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("1\n")
    assert cli.run(["restore", "--backend", "capture"], stdin, stdout, stderr) == cli.EXIT_REFUSED
    retry = "termrecall restore --retry interrupted-attempt"
    assert retry in stdout.getvalue() and retry in stderr.getvalue()
    assert client.requests == [RestoreListRequest()]


@pytest.mark.parametrize("changed", [False, True])
def test_capture_loads_all_roster_pages_before_opening_tabs(monkeypatch: pytest.MonkeyPatch, changed: bool) -> None:
    first, second = items()
    roster_token = "c" * 32
    captured_at = "2026-08-20T10:00:00Z"
    page_two = RestoreListResponse("workspace-a", (second,), (), roster_token=roster_token, captured_at=captured_at)
    if changed:
        page_two = ErrorResponse(ProtocolError(ErrorCode.WORKSPACE_MISMATCH, "recovery workspace rejected"))
    client = FakeClient([
        RestoreListResponse("workspace-a", (first,), (), 1, roster_token, captured_at),
        page_two,
        RestoreResultResponse("workspace-a", "attempt-a", (), ()),
    ])
    monkeypatch.setattr(cli, "_service_client", lambda: client)
    stdin, stdout, stderr = streams("2\ny\n")
    result = cli.run(["restore", "--backend", "capture", "--directory-only"], stdin, stdout, stderr)
    assert client.requests[:2] == [RestoreListRequest(), RestoreListRequest("workspace-a", offset=1, roster_token=roster_token)]
    if changed:
        assert result == cli.EXIT_FAILURE
        assert len(client.requests) == 2
    else:
        assert result == cli.EXIT_OK
        assert captured_at in stdout.getvalue()
        assert client.requests[-1] == RestoreExecuteRequest("workspace-a", ("item-b",), ())
