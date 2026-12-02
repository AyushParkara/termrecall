import os
import shlex
import subprocess
from pathlib import Path

import pytest

from termrecall.adapters.base import LaunchItem, _COMMAND_WRAPPER as WRAPPER
from termrecall.adapters.kitty import DEFAULT_LAUNCH_TIMEOUT, KittyAdapter
from termrecall.model import OutcomeKind, RestorationLevel

EXECUTABLE = "/usr/bin/kitty"


def adapter_with_executable(
    runner=None,
    *,
    launch_timeout: float = DEFAULT_LAUNCH_TIMEOUT,
) -> KittyAdapter:
    return KittyAdapter(
        lambda _: EXECUTABLE,
        runner=runner,
        launch_timeout=launch_timeout,
    )


def test_restore_preserves_window_membership_and_tab_order(tmp_path: Path) -> None:
    from termrecall.model import TerminalPlacement

    adapter = KittyAdapter(lambda name: name)
    folders = [tmp_path / name for name in ("first", "second", "third")]
    for folder in folders:
        folder.mkdir()
    items = [
        LaunchItem("second", folders[1], None, placement=TerminalPlacement("window-a", 1)),
        LaunchItem("third", folders[2], None, placement=TerminalPlacement("window-b", 0)),
        LaunchItem("first", folders[0], None, ("pi", "--session", "/history/pi.jsonl"),
                   TerminalPlacement("window-a", 0)),
    ]
    (action,) = adapter.plan(items)
    session = session_of(action)
    first, second = session.split("new_os_window\n")
    assert session.startswith("new_tab\n")
    assert first.index(str(folders[0])) < first.index(str(folders[1]))
    assert "'pi' '--session' '/history/pi.jsonl'" in first
    assert str(folders[2]) in second
    assert set(action.item_ids) == {"first", "second", "third"}


def test_workspace_routes_tabs_to_their_recorded_terminal(tmp_path: Path) -> None:
    from termrecall.adapters.gnome import GnomeTerminalAdapter
    from termrecall.adapters.registry import WorkspaceAdapter

    gnome = GnomeTerminalAdapter(lambda name: name)
    kitty = KittyAdapter(lambda name: name)
    adapter = WorkspaceAdapter({"k1": kitty, "g": gnome, "k2": kitty})

    actions = adapter.plan([LaunchItem(item_id, tmp_path, None) for item_id in ("k1", "g", "k2")])
    assert [(action.argv[0], tuple(action.item_ids)) for action in actions] == [
        ("kitty", ("k1", "k2")), ("gnome-terminal", ("g",))
    ]


def test_adapter_name_is_kitty() -> None:
    assert KittyAdapter(lambda _: EXECUTABLE).name == "kitty"


def test_detect_uses_injected_executable_resolver() -> None:
    requested: list[str] = []

    def which(name: str) -> str | None:
        requested.append(name)
        return EXECUTABLE

    assert KittyAdapter(which).detect()
    assert requested == ["kitty"]
    assert not KittyAdapter(lambda _: None).detect()


def test_capabilities_claim_tabs_and_grouping() -> None:
    caps = adapter_with_executable().capabilities()
    assert caps.tabs and caps.directories and caps.command_launch
    assert caps.deterministic_grouping is True


def session_of(action) -> str:
    return action.session


def test_interactive_plan_sends_session_on_stdin_and_detaches(tmp_path: Path) -> None:
    action = adapter_with_executable().plan([LaunchItem("item-a", tmp_path, None)])[0]

    assert action.item_ids == ("item-a",)
    # --detach: the foreground kitty process would otherwise be killed on timeout.
    # `--session -` reads stdin, so no temp file is left behind.
    assert action.argv == (EXECUTABLE, "--detach", "--session", "-")
    assert session_of(action) == f"new_tab\ncd {tmp_path}\nlaunch\n"
    assert action.level is RestorationLevel.PARTIAL
    assert action.warnings == ()


def test_approved_command_is_shell_quoted_data_after_fixed_wrapper(tmp_path: Path) -> None:
    command = "printf '%s' '$HOME; it'\\''s data'\nprintf done"
    action = adapter_with_executable().plan([LaunchItem("item-a", tmp_path, command)])[0]

    launch = [line for line in session_of(action).splitlines() if line.startswith("launch ")]
    assert len(launch) == 1
    import shlex

    # kitty splits `launch` with POSIX shlex rules; the tokens must round-trip.
    assert shlex.split(launch[0])[1:] == [
        "bash", "-c", WRAPPER, "bash", "printf", "%s", "$HOME; it's data", "printf", "done",
    ]
    assert command not in WRAPPER
    assert action.level is RestorationLevel.RECONSTRUCTED


def test_distinct_commands_grouped_into_single_window(tmp_path: Path) -> None:
    actions = adapter_with_executable().plan(
        [
            LaunchItem("a", tmp_path, "python3 -m http.server"),
            LaunchItem("b", tmp_path, "npm run dev"),
        ]
    )
    assert len(actions) == 1
    assert actions[0].item_ids == ("a", "b")
    assert session_of(actions[0]).count("new_tab") == 2
    # one kitty invocation = one OS window; no `new_os_window` in the session
    assert "new_os_window" not in session_of(actions[0])


def test_directory_only_tab_has_a_window_before_the_next_tab(tmp_path: Path) -> None:
    first, idle, last = (tmp_path / name for name in ("first", "idle", "last"))
    for path in (first, idle, last):
        path.mkdir()
    (action,) = adapter_with_executable().plan((
        LaunchItem("first", first, "printf %s first"),
        LaunchItem("idle", idle, None),
        LaunchItem("last", last, "printf %s last"),
    ))

    # Kitty drops an empty tab before starting the next tab. A bare launch
    # gives the directory-only tab a window with the configured shell.
    assert f"new_tab\ncd {idle}\nlaunch\nnew_tab\ncd {last}\n" in session_of(action)


def test_kitty_session_round_trips_an_empty_command_argument(tmp_path: Path) -> None:
    (action,) = adapter_with_executable().plan((
        LaunchItem("native", tmp_path, None, ("printf", "<%s>", "", "xmarker")),
    ))
    launch = next(line for line in session_of(action).splitlines() if line.startswith("launch "))
    argv = shlex.split(launch)[1:]
    assert all(argv)  # Kitty 0.32 discards empty quoted tokens from session lines.
    result = subprocess.run(
        argv, input="exit\n", capture_output=True, text=True, cwd=tmp_path, timeout=5,
        env={**os.environ, "HOME": str(tmp_path), "HISTFILE": "/dev/null"},
    )
    assert result.returncode == 0
    assert result.stdout.startswith("<><xmarker>")


def test_dollar_in_directory_is_escaped_for_kitty_expansion(tmp_path: Path) -> None:
    directory = tmp_path / "a$HOME b"
    directory.mkdir()
    action = adapter_with_executable().plan([LaunchItem("a", directory, None)])[0]

    assert f"cd {tmp_path}/a$$HOME b\n" in session_of(action)


def test_newline_or_edge_whitespace_in_directory_cannot_inject_session_lines(tmp_path: Path) -> None:
    newline = tmp_path / "x\nlaunch rm -rf ."
    newline.mkdir()
    padded = tmp_path / "padded "
    padded.mkdir()
    actions = adapter_with_executable().plan([LaunchItem("n", newline, None), LaunchItem("p", padded, None)])

    assert [action.argv for action in actions] == [(), ()]
    assert all(action.warnings == ("directory unavailable",) for action in actions)


@pytest.mark.parametrize("cwd", [Path("relative"), Path("/definitely/missing/task-11")])
def test_plan_skips_non_absolute_or_missing_directory(cwd: Path) -> None:
    actions = adapter_with_executable().plan([LaunchItem("item-a", cwd, None)])
    assert actions[0].level is RestorationLevel.UNAVAILABLE


def test_plan_skips_file_as_directory(tmp_path: Path) -> None:
    file_path = tmp_path / "not-a-directory"
    file_path.write_text("data")
    actions = adapter_with_executable().plan([LaunchItem("item-a", file_path, None)])
    assert actions[0].level is RestorationLevel.UNAVAILABLE


def test_missing_terminal_executable_plans_unavailable_without_argv(
    tmp_path: Path,
) -> None:
    action = KittyAdapter(lambda _: None).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]

    assert action.argv == ()
    assert action.level is RestorationLevel.UNAVAILABLE
    assert action.warnings == ("terminal executable unavailable",)


def test_execute_records_success_without_opening_terminal(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []

    def runner(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    action = adapter_with_executable(runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcomes = adapter_with_executable(runner).execute([action], "attempt-a")

    assert calls == [(action.argv, {"timeout": DEFAULT_LAUNCH_TIMEOUT, "input": session_of(action)})]
    assert outcomes[0].item_id == "item-a"
    assert outcomes[0].kind is OutcomeKind.SUCCESS
    assert "item-a" in outcomes[0].message


def test_execute_maps_nonzero_to_failure_and_redacts_command(tmp_path: Path) -> None:
    secret = "SECRET_COMMAND_BODY"

    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 17, "", secret)

    action = adapter_with_executable(runner).plan(
        [LaunchItem("item-a", tmp_path, secret)]
    )[0]
    outcome = adapter_with_executable(runner).execute([action], "attempt-a")[0]

    assert outcome.kind is OutcomeKind.FAILURE
    assert "item-a" in outcome.message
    assert secret not in outcome.message
    assert "17" in outcome.message


def test_unlaunchable_items_get_their_own_outcomes(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, "", "")

    adapter = adapter_with_executable(runner)
    adapter = KittyAdapter(lambda name: None if name == "no-such-tool" else EXECUTABLE, runner=runner)
    outcomes = adapter.execute(
        adapter.plan(
            [
                LaunchItem("gone", Path("/definitely/missing/kitty"), None),
                LaunchItem("a", tmp_path, None),
                LaunchItem("b", tmp_path, "no-such-tool"),
                LaunchItem("c", tmp_path, None),
            ]
        ),
        "attempt-a",
    )

    assert [(o.item_id, o.kind) for o in outcomes] == [
        ("gone", OutcomeKind.SKIP),
        ("a", OutcomeKind.SUCCESS),
        ("c", OutcomeKind.SUCCESS),
        ("b", OutcomeKind.SKIP),
    ]
    assert "command executable unavailable" in outcomes[3].message


def test_execute_maps_missing_executable_to_skip_unavailable(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        raise FileNotFoundError

    action = adapter_with_executable(runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcome = adapter_with_executable(runner).execute([action], "attempt-a")[0]

    assert outcome.kind is OutcomeKind.SKIP
    assert "item-a" in outcome.message
    assert "unavailable" in outcome.message


def test_execute_skips_preplanned_unavailable_action(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        raise AssertionError("runner must not be called")

    action = KittyAdapter(lambda _: None, runner=runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcome = KittyAdapter(lambda _: None, runner=runner).execute(
        [action], "attempt-a"
    )[0]

    assert outcome.kind is OutcomeKind.SKIP
    assert "item-a" in outcome.message
    assert "unavailable" in outcome.message


def test_execute_maps_timeout_to_retryable_failure(tmp_path: Path) -> None:
    secret = "SECRET_COMMAND_BODY"

    received: list[float] = []

    def runner(argv, **kwargs):
        received.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=secret, stderr=secret)

    adapter = adapter_with_executable(runner, launch_timeout=0.01)
    action = adapter.plan([LaunchItem("item-a", tmp_path, secret)])[0]
    outcome = adapter.execute([action], "attempt-a")[0]

    assert received == [0.01]
    assert outcome.kind is OutcomeKind.FAILURE
    assert "item-a" in outcome.message
    assert "retryable" in outcome.message
    assert secret not in outcome.message


def test_execute_uses_subprocess_run_with_shell_disabled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def fake_run(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    adapter_with_executable().execute([action], "attempt-a")

    assert calls == [
        (
            action.argv,
            {
                "shell": False,
                "text": True,
                "capture_output": True,
                "timeout": DEFAULT_LAUNCH_TIMEOUT,
                "input": session_of(action),
            },
        )
    ]


def test_rejects_non_positive_launch_timeout() -> None:
    with pytest.raises(ValueError, match="launch timeout must be positive"):
        KittyAdapter(lambda _: EXECUTABLE, launch_timeout=0)
