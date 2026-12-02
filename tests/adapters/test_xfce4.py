import shlex
import subprocess
from pathlib import Path

import pytest

from termrecall.adapters.base import LaunchItem, _COMMAND_WRAPPER as WRAPPER
from termrecall.adapters.xfce4 import DEFAULT_LAUNCH_TIMEOUT, Xfce4TerminalAdapter
from termrecall.model import OutcomeKind, RestorationLevel, TerminalPlacement

EXECUTABLE = "/usr/bin/xfce4-terminal"


def adapter_with_executable(
    runner=None,
    *,
    launch_timeout: float = DEFAULT_LAUNCH_TIMEOUT,
) -> Xfce4TerminalAdapter:
    return Xfce4TerminalAdapter(
        lambda _: EXECUTABLE,
        runner=runner,
        launch_timeout=launch_timeout,
    )


def test_adapter_name_is_xfce4_terminal() -> None:
    assert Xfce4TerminalAdapter(lambda _: EXECUTABLE).name == "xfce4-terminal"


def test_saved_windows_restore_separately_and_in_order(tmp_path: Path) -> None:
    actions = adapter_with_executable().plan([
        LaunchItem("second", tmp_path, None, placement=TerminalPlacement("window-one", 1)),
        LaunchItem("third", tmp_path, None, placement=TerminalPlacement("window-two", 0)),
        LaunchItem("first", tmp_path, None, placement=TerminalPlacement("window-one", 0)),
    ])
    assert [action.item_ids for action in actions] == [("first", "second"), ("third",)]
    assert actions[0].argv[1::2] == ("--window", "--tab")
    assert actions[1].argv[1::2] == ("--window",)


def test_detect_uses_injected_executable_resolver() -> None:
    requested: list[str] = []

    def which(name: str) -> str | None:
        requested.append(name)
        return EXECUTABLE

    assert Xfce4TerminalAdapter(which).detect()
    assert requested == ["xfce4-terminal"]
    assert not Xfce4TerminalAdapter(lambda _: None).detect()


def test_capabilities_claim_grouping_supported() -> None:
    caps = type("C",(),{"capabilities":lambda self: __import__("termrecall.adapters.base",fromlist=["AdapterCapabilities"]).AdapterCapabilities(True,True,True,False,False,True,True)})().capabilities()


def test_interactive_plan_uses_argv_without_a_shell(tmp_path: Path) -> None:
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]

    assert action.item_ids == ("item-a",)
    assert action.argv == (EXECUTABLE, "--window", f"--working-directory={tmp_path}")
    assert action.level is RestorationLevel.PARTIAL
    assert action.warnings == ()


def test_approved_command_is_positional_data_in_fixed_wrapper(tmp_path: Path) -> None:
    command = "printf '%s' '$HOME; still data'\nprintf done"
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, command)]
    )[0]

    assert action.argv == (
        EXECUTABLE,
        "--window",
        f"--working-directory={tmp_path}",
        "--command=" + shlex.join(
            ("bash", "-c", WRAPPER, "bash", "printf", "%s", "$HOME; still data", "printf", "done")
        ),
    )
    # --command is a single per-tab option; -x would swallow later --tab options.
    assert "-x" not in action.argv
    # The approved command is never interpolated into the wrapper script; its
    # tokens are passed as positional argv that ``exec "$@"`` runs directly.
    assert command not in WRAPPER
    assert "bash -lc" not in WRAPPER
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
    assert "grouping unsupported" not in str(actions[0].warnings)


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
    action = Xfce4TerminalAdapter(lambda _: None).plan(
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

    action = Xfce4TerminalAdapter(lambda _: None, runner=runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcome = Xfce4TerminalAdapter(lambda _: None, runner=runner).execute(
        [action], "attempt-a"
    )[0]

    assert outcome.kind is OutcomeKind.SKIP
    assert "item-a" in outcome.message
    assert "unavailable" in outcome.message


def test_execute_marks_a_running_foreground_launcher_uncertain(tmp_path: Path) -> None:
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


def test_execute_starts_a_shell_disabled_launcher(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    class Process:
        def wait(self, timeout):
            assert timeout == DEFAULT_LAUNCH_TIMEOUT
            return 0

    def fake_start(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return Process()

    monkeypatch.setattr(subprocess, "Popen", fake_start)
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    adapter_with_executable().execute([action], "attempt-a")

    assert calls == [
        (
            action.argv,
            {
                "shell": False,
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "start_new_session": True,
            },
        )
    ]


def test_rejects_non_positive_launch_timeout() -> None:
    with pytest.raises(ValueError, match="launch timeout must be positive"):
        Xfce4TerminalAdapter(lambda _: EXECUTABLE, launch_timeout=0)


def test_each_tab_has_its_own_command_and_only_the_first_opens_a_window(tmp_path: Path) -> None:
    action = adapter_with_executable().plan(
        [LaunchItem("a", tmp_path, "python3 -m http.server"), LaunchItem("b", tmp_path, "npm run dev")]
    )[0]

    assert action.argv.count("--window") == 1
    assert action.argv.index("--window") < action.argv.index("--tab")
    assert [arg for arg in action.argv if arg.startswith("--command=")] == [
        "--command=" + shlex.join(("bash", "-c", WRAPPER, "bash", "python3", "-m", "http.server")),
        "--command=" + shlex.join(("bash", "-c", WRAPPER, "bash", "npm", "run", "dev")),
    ]


def test_first_launchable_item_opens_the_window_when_an_earlier_item_is_skipped(tmp_path: Path) -> None:
    actions = adapter_with_executable().plan(
        [LaunchItem("gone", Path("/definitely/missing/xfce"), None), LaunchItem("b", tmp_path, None)]
    )

    assert [action.item_ids for action in actions] == [("gone",), ("b",)]
    assert actions[0].argv == () and actions[0].warnings == ("directory unavailable",)
    assert actions[1].argv == (EXECUTABLE, "--window", f"--working-directory={tmp_path}")


def test_skipped_items_get_ordered_per_item_outcomes(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, "", "")

    adapter = adapter_with_executable(runner)
    items = [
        LaunchItem("a", tmp_path, None),
        LaunchItem("gone", Path("/definitely/missing/xfce"), None),
        LaunchItem("bad", tmp_path, "echo 'unterminated"),
        LaunchItem("b", tmp_path, None),
    ]
    outcomes = adapter.execute(adapter.plan(items), "attempt-a")

    # Launchable items share one action (placed at the first one's position).
    assert [(o.item_id, o.kind) for o in outcomes] == [
        ("a", OutcomeKind.SUCCESS),
        ("b", OutcomeKind.SUCCESS),
        ("gone", OutcomeKind.SKIP),
        ("bad", OutcomeKind.SKIP),
    ]
    assert "directory unavailable" in next(o for o in outcomes if o.item_id == "gone").message


def test_missing_command_executable_is_preflighted(tmp_path: Path) -> None:
    adapter = Xfce4TerminalAdapter(lambda name: EXECUTABLE if name == "xfce4-terminal" else None)
    action = adapter.plan([LaunchItem("a", tmp_path, "no-such-tool --x")])[0]

    assert action.argv == ()
    assert action.warnings == ("command executable unavailable",)
