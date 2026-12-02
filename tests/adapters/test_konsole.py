import subprocess
from pathlib import Path
from threading import Event

import pytest

from termrecall.adapters.base import LaunchItem, _COMMAND_WRAPPER as WRAPPER
from termrecall.adapters.konsole import DEFAULT_LAUNCH_TIMEOUT, KonsoleAdapter
from termrecall.model import OutcomeKind, RestorationLevel

EXECUTABLE = "/usr/bin/konsole"


def adapter_with_executable(
    runner=None,
    *,
    launch_timeout: float = DEFAULT_LAUNCH_TIMEOUT,
) -> KonsoleAdapter:
    return KonsoleAdapter(
        lambda _: EXECUTABLE,
        runner=runner,
        launch_timeout=launch_timeout,
    )


def test_adapter_name_is_konsole() -> None:
    assert KonsoleAdapter(lambda _: EXECUTABLE).name == "konsole"


def test_detect_uses_injected_executable_resolver() -> None:
    requested: list[str] = []

    def which(name: str) -> str | None:
        requested.append(name)
        return EXECUTABLE

    assert KonsoleAdapter(which).detect()
    assert requested == ["konsole"]
    assert not KonsoleAdapter(lambda _: None).detect()


def test_captured_windows_keep_their_own_ordered_tabs(tmp_path: Path) -> None:
    from termrecall.model import TerminalPlacement

    adapter = adapter_with_executable()
    actions = adapter.plan([
        LaunchItem("second", tmp_path, None, placement=TerminalPlacement("window-one", 1)),
        LaunchItem("first", tmp_path, "printf hello", placement=TerminalPlacement("window-one", 0)),
        LaunchItem("third", tmp_path, None, placement=TerminalPlacement("window-two", 0)),
    ])
    assert [a.item_ids for a in actions] == [("first", "second"), ("third",)]
    assert "--tabs-from-file" in actions[0].argv
    assert "--tabs-from-file" not in actions[1].argv


def test_capabilities_claim_grouping_for_known_windows() -> None:
    caps = adapter_with_executable().capabilities()
    assert caps.directories and caps.command_launch
    assert caps.tabs and caps.windows
    assert caps.deterministic_grouping


def test_interactive_plan_groups_into_single_window(tmp_path: Path) -> None:
    actions = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, None)]
    )
    assert len(actions) == 1
    action = actions[0]
    assert action.item_ids == ("item-a",)
    assert action.argv == (EXECUTABLE, "--workdir", str(tmp_path))
    assert action.level is RestorationLevel.PARTIAL
    assert action.warnings == ()


def test_multiple_items_open_separate_windows_because_e_swallows_later_options(tmp_path: Path) -> None:
    actions = adapter_with_executable().plan(
        [LaunchItem("a", tmp_path, "npm run dev"), LaunchItem("b", tmp_path, None)]
    )
    assert [action.item_ids for action in actions] == [("a",), ("b",)]
    assert all("--new-tab" not in action.argv for action in actions)
    assert actions[0].argv[-1] == "dev" and actions[1].argv == (EXECUTABLE, "--workdir", str(tmp_path))
    assert all("separate windows" in action.warnings[0] for action in actions)


def test_approved_command_is_positional_data_in_fixed_wrapper(tmp_path: Path) -> None:
    command = "printf '%s' '$1; still data'\nprintf done"
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, command)]
    )[0]

    assert action.item_ids == ("item-a",)
    assert action.argv == (
        EXECUTABLE,
        "--workdir",
        str(tmp_path),
        "-e",
        "bash",
        "-c",
        WRAPPER,
        "bash",
        "printf",
        "%s",
        "$1; still data",
        "printf",
        "done",
    )
    assert command not in WRAPPER
    assert "bash -lc" not in WRAPPER
    assert action.level is RestorationLevel.RECONSTRUCTED


def test_unlaunchable_item_gets_its_own_skip_outcome(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, "", "")

    adapter = adapter_with_executable(runner)
    outcomes = adapter.execute(
        adapter.plan([LaunchItem("gone", Path("relative"), None), LaunchItem("b", tmp_path, None)]), "attempt-a"
    )
    assert [(o.item_id, o.kind) for o in outcomes] == [("gone", OutcomeKind.SKIP), ("b", OutcomeKind.SUCCESS)]


@pytest.mark.parametrize("cwd", [Path("relative"), Path("/definitely/missing/task-11")])
def test_plan_skips_non_absolute_or_missing_directory(cwd: Path) -> None:
    # Grouped restore skips bad cwds (marking them UNAVAILABLE) instead of
    # aborting the whole window when one folder is missing.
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
    action = KonsoleAdapter(lambda _: None).plan(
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

    assert calls == [(action.argv, {"timeout": DEFAULT_LAUNCH_TIMEOUT})]
    assert outcomes[0].item_id == "item-a"
    assert outcomes[0].kind is OutcomeKind.SUCCESS
    assert "item-a" in outcomes[0].message


def test_execute_maps_nonzero_to_failure_and_redacts_command(tmp_path: Path) -> None:
    secret = "SECRET_COMMAND_BODY"

    def runner(argv, **kwargs):
        assert kwargs == {"timeout": DEFAULT_LAUNCH_TIMEOUT}
        return subprocess.CompletedProcess(argv, 17, "", secret)

    action = adapter_with_executable(runner).plan(
        [LaunchItem("item-a", tmp_path, secret)]
    )[0]
    outcome = adapter_with_executable(runner).execute([action], "attempt-a")[0]

    assert outcome.kind is OutcomeKind.FAILURE
    assert "item-a" in outcome.message
    assert secret not in outcome.message
    assert "17" in outcome.message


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

    action = KonsoleAdapter(lambda _: None, runner=runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcome = KonsoleAdapter(lambda _: None, runner=runner).execute(
        [action], "attempt-a"
    )[0]

    assert outcome.kind is OutcomeKind.SKIP
    assert "item-a" in outcome.message
    assert "unavailable" in outcome.message


def test_execute_marks_an_unconfirmed_foreground_launch_uncertain(tmp_path: Path) -> None:
    secret = "SECRET_COMMAND_BODY"

    received: list[float] = []

    def runner(argv, **kwargs):
        received.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=secret, stderr=secret)

    adapter = adapter_with_executable(runner, launch_timeout=0.01)
    action = adapter.plan([LaunchItem("item-a", tmp_path, secret)])[0]
    outcome = adapter.execute([action], "attempt-a")[0]

    assert received == [0.01]
    assert outcome.kind is OutcomeKind.UNCERTAIN
    assert "item-a" in outcome.message
    assert "uncertain" in outcome.message
    assert secret not in outcome.message


def test_execute_starts_shell_disabled_foreground_launcher(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = []
    waited = []

    class Launcher:
        def wait(self, timeout):
            waited.append(timeout)
            return 0

    def start(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return Launcher()

    monkeypatch.setattr(subprocess, "Popen", start)
    adapter = adapter_with_executable()
    (action,) = adapter.plan([LaunchItem("item-a", tmp_path, None)])
    adapter.execute([action], "attempt-a")

    assert calls == [(action.argv, {
        "shell": False,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "start_new_session": True,
    })]
    assert waited == [DEFAULT_LAUNCH_TIMEOUT]


def test_rejects_non_positive_launch_timeout() -> None:
    with pytest.raises(ValueError, match="launch timeout must be positive"):
        KonsoleAdapter(lambda _: EXECUTABLE, launch_timeout=0)


def test_foreground_launches_overlap_and_outcomes_keep_selection_order(tmp_path: Path) -> None:
    first_waiting = Event()
    second_started = Event()
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()

    def runner(argv, *, timeout):
        if argv[-1] == str(first):
            first_waiting.set()
            assert second_started.wait(2)
            raise subprocess.TimeoutExpired(argv, timeout)
        assert first_waiting.wait(2)
        second_started.set()
        return subprocess.CompletedProcess(argv, 17, "", "")

    adapter = adapter_with_executable(runner, launch_timeout=2)
    actions = adapter.plan((LaunchItem("first", first, None), LaunchItem("second", second, None)))

    outcomes = adapter.execute(actions, "attempt-a")

    assert [(outcome.item_id, outcome.kind) for outcome in outcomes] == [
        ("first", OutcomeKind.UNCERTAIN), ("second", OutcomeKind.FAILURE),
    ]


def test_macro_expansion_cannot_change_approved_arguments_or_working_directory(tmp_path: Path) -> None:
    dollars = tmp_path / "$HOME directory"
    dollars.mkdir()
    adapter = adapter_with_executable()
    actions = adapter.plan((
        LaunchItem("macro-arg", tmp_path, None, ("printf", "%s", "$HOME")),
        LaunchItem("macro-dir", dollars, None),
        LaunchItem("literal", tmp_path, None, ("printf", "%s", "$1")),
    ))

    assert [action.level for action in actions] == [
        RestorationLevel.UNAVAILABLE, RestorationLevel.UNAVAILABLE, RestorationLevel.RECONSTRUCTED,
    ]
    assert actions[2].argv[-1] == "$1"
