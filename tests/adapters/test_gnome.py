import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from termrecall.adapters.base import LaunchItem, _COMMAND_WRAPPER as WRAPPER
from termrecall.adapters.gnome import DEFAULT_LAUNCH_TIMEOUT, GnomeTerminalAdapter
from termrecall.model import OutcomeKind, RestorationLevel, TerminalPlacement

EXECUTABLE = "/usr/bin/gnome-terminal"
SERVICE = "GNOME_TERMINAL_SERVICE=:1.17\n"
OPENED_TAB = SERVICE + "GNOME_TERMINAL_SCREEN=/org/gnome/Terminal/screen/one\n"
TERMINAL_HELP = "  -p, --print-environment  Print environment variables\n  --tab  Open a new tab\n"


def adapter_with_executable(
    runner=None,
    *,
    launch_timeout: float = DEFAULT_LAUNCH_TIMEOUT,
) -> GnomeTerminalAdapter:
    def run(argv, **kwargs):
        if argv[1:] == ("--help-all",):
            return subprocess.CompletedProcess(argv, 0, TERMINAL_HELP, "")
        assert runner is not None
        return runner(argv, **kwargs)

    return GnomeTerminalAdapter(
        lambda _: EXECUTABLE,
        runner=run,
        launch_timeout=launch_timeout,
    )


def test_detect_uses_injected_executable_resolver() -> None:
    requested: list[str] = []

    def which(name: str) -> str | None:
        requested.append(name)
        return EXECUTABLE

    assert GnomeTerminalAdapter(which).detect()
    assert requested == ["gnome-terminal"]
    assert not GnomeTerminalAdapter(lambda _: None).detect()


def test_saved_windows_restore_separately_and_in_order(tmp_path: Path) -> None:
    adapter = adapter_with_executable()
    actions = adapter.plan([
        LaunchItem("second", tmp_path, None, placement=TerminalPlacement("window-one", 1)),
        LaunchItem("third", tmp_path, None, placement=TerminalPlacement("window-two", 0)),
        LaunchItem("first", tmp_path, None, placement=TerminalPlacement("window-one", 0)),
    ])
    assert [(action.item_ids[0], action.argv[2]) for action in actions] == [
        ("first", "--window"), ("second", "--tab"), ("third", "--window"),
    ]


def test_failed_window_lead_never_targets_a_previous_window(tmp_path: Path) -> None:
    responses = iter(((0, OPENED_TAB), (1, "")))

    def run(argv, **kwargs):
        status, stdout = next(responses)
        return subprocess.CompletedProcess(argv, status, stdout, "")

    adapter = adapter_with_executable(run)
    actions = adapter.plan([
        LaunchItem("first", tmp_path, None, placement=TerminalPlacement("window-one", 0)),
        LaunchItem("second", tmp_path, None, placement=TerminalPlacement("window-two", 0)),
        LaunchItem("third", tmp_path, None, placement=TerminalPlacement("window-two", 1)),
    ])
    assert [outcome.kind for outcome in adapter.execute(actions, "failed-window")] == [
        OutcomeKind.SUCCESS, OutcomeKind.FAILURE, OutcomeKind.SKIP,
    ]


def test_interactive_plan_uses_argv_without_a_shell(tmp_path: Path) -> None:
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]

    assert action.item_ids == ("item-a",)
    assert action.argv == (
        EXECUTABLE, "--print-environment", "--window", "--working-directory", str(tmp_path)
    )
    assert action.level is RestorationLevel.PARTIAL
    assert action.warnings == ()


def test_approved_command_is_positional_data_in_fixed_wrapper(tmp_path: Path) -> None:
    command = "printf '%s' '$HOME; still data'\nprintf done"
    action = adapter_with_executable().plan(
        [LaunchItem("item-a", tmp_path, command)]
    )[0]

    assert action.argv[action.argv.index("--") + 1:] == (
        "bash",
        "-c",
        WRAPPER,
        "bash",
        "printf",
        "%s",
        "$HOME; still data",
        "printf",
        "done",
    )
    # The approved command is never interpolated into the wrapper script; its
    # tokens are passed as positional argv that ``"$@"`` runs directly.
    assert command not in WRAPPER
    assert "bash -lc" not in WRAPPER
    assert action.level is RestorationLevel.RECONSTRUCTED


def test_per_tab_options_survive_two_commands_with_an_idle_tab(tmp_path: Path) -> None:
    project = tmp_path / "project with spaces"
    project.mkdir()
    idle = tmp_path / "idle shell dir"
    idle.mkdir()
    first_command = "python3 -m http.server"
    second_command = "npm run dev 'two words' '' 'a#b' '--tab'"
    calls = []

    def runner(argv, **kwargs):
        calls.append((argv, kwargs.get("env", {})))
        return subprocess.CompletedProcess(argv, 0, OPENED_TAB.replace("one", str(len(calls))), "")

    adapter = adapter_with_executable(runner)
    actions = adapter.plan(
        [
            LaunchItem("a", project, first_command),
            LaunchItem("idle", idle, None),
            LaunchItem("b", project, second_command),
        ]
    )
    outcomes = adapter.execute(actions, "a")
    assert [(outcome.item_id, outcome.kind) for outcome in outcomes] == [
        ("a", OutcomeKind.SUCCESS), ("idle", OutcomeKind.SUCCESS), ("b", OutcomeKind.SUCCESS),
    ]
    assert len(calls) == 3
    first, idle_tab, last = (argv for argv, _ in calls)
    assert first == (
        EXECUTABLE, "--print-environment", "--window", "--working-directory", str(project),
        "--", "bash", "-c", WRAPPER, "bash", "python3", "-m", "http.server",
    )
    assert idle_tab == (EXECUTABLE, "--print-environment", "--tab", "--working-directory", str(idle))
    assert last == (
        EXECUTABLE, "--print-environment", "--tab", "--working-directory", str(project), "--",
        "bash", "-c", WRAPPER, "bash", "npm", "run", "dev", "two words", "", "a#b", "--tab",
    )
    for index in (1, 2):
        assert calls[index][1]["GNOME_TERMINAL_SERVICE"] == ":1.17"
        assert calls[index][1]["GNOME_TERMINAL_SCREEN"] == f"/org/gnome/Terminal/screen/{index}"


def test_native_arguments_arrive_unchanged(tmp_path: Path) -> None:
    extra_args = ("--session", "path with 'quotes'", "", "$HOME", "#literal", "tab\tvalue")
    native_argv = (sys.executable, "-c", "import sys; print(repr(sys.argv[1:]))", *extra_args)
    (action,) = adapter_with_executable().plan(
        [LaunchItem("a", tmp_path, None, native_argv=native_argv)]
    )
    terminal_argv = action.argv[action.argv.index("--") + 1:]
    child = subprocess.run(terminal_argv, check=True, cwd=tmp_path, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert child.stdout.splitlines()[0] == repr(list(extra_args))


def test_native_command_does_not_run_in_terminal_fallback_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = tmp_path / "vanished worktree"
    is_dir = Path.is_dir
    monkeypatch.setattr(Path, "is_dir", lambda path: path == project or is_dir(path))
    native_argv = (sys.executable, "-c", "from pathlib import Path; Path('started').touch()")
    adapter = GnomeTerminalAdapter(lambda name: EXECUTABLE if name == "gnome-terminal" else shutil.which(name))
    (action,) = adapter.plan([LaunchItem("a", project, None, native_argv=native_argv)])

    # Simulate VTE falling back to a different cwd after the preflight ran.
    child = subprocess.run(action.argv[action.argv.index("--") + 1:], cwd=tmp_path, capture_output=True)
    assert child.returncode != 0
    assert not (tmp_path / "started").exists()


def test_preflight_preserves_order_and_skips_only_unavailable_items(tmp_path: Path) -> None:
    def which(name):
        return {"gnome-terminal": EXECUTABLE, "pi": "/usr/bin/pi"}.get(name)

    launches = []

    def runner(argv, **kwargs):
        if argv[1:] == ("--help-all",):
            return subprocess.CompletedProcess(argv, 0, TERMINAL_HELP, "")
        launches.append(argv)
        return subprocess.CompletedProcess(argv, 0, OPENED_TAB.replace("one", str(len(launches))), "")

    adapter = GnomeTerminalAdapter(which, runner)
    outcomes = adapter.execute(adapter.plan([
        LaunchItem("missing-dir", tmp_path / "missing", None),
        LaunchItem("idle", tmp_path, None),
        LaunchItem("missing-program", tmp_path, None, native_argv=("absent", "resume")),
        LaunchItem("malformed-command", tmp_path, "unclosed '"),
        LaunchItem("native", tmp_path, None, native_argv=("pi", "--session", "id")),
    ]), "attempt-a")

    assert [(outcome.item_id, outcome.kind) for outcome in outcomes] == [
        ("missing-dir", OutcomeKind.SKIP),
        ("idle", OutcomeKind.SUCCESS),
        ("missing-program", OutcomeKind.SKIP),
        ("malformed-command", OutcomeKind.SKIP),
        ("native", OutcomeKind.SUCCESS),
    ]
    assert "directory unavailable" in outcomes[0].message
    assert "executable unavailable" in outcomes[2].message
    assert "command arguments unavailable" in outcomes[3].message
    assert [argv[2] for argv in launches] == ["--window", "--tab"]


def test_missing_tab_option_plans_labeled_separate_windows(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        if argv[1:] == ("--help-all",):
            return subprocess.CompletedProcess(argv, 0, "  --print-environment\n", "")
        return subprocess.CompletedProcess(argv, 0, OPENED_TAB, "")

    adapter = GnomeTerminalAdapter(lambda _: EXECUTABLE, runner)
    actions = adapter.plan([
        LaunchItem("native", tmp_path, None, native_argv=("pi", "--session", "id")),
        LaunchItem("idle", tmp_path, None),
    ])
    assert [action.item_ids for action in actions] == [("native",), ("idle",)]
    assert all("--window" in action.argv and "--tab" not in action.argv for action in actions)
    assert all("separate windows" in " ".join(action.warnings) for action in actions)
    assert "--" in actions[0].argv
    assert actions[0].argv[-3:] == ("pi", "--session", "id")
    assert all("separate window" in outcome.message for outcome in adapter.execute(actions, "a"))


def test_missing_tab_acknowledgement_preserves_confirmed_outcomes(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        report = OPENED_TAB if "--window" in argv else SERVICE
        return subprocess.CompletedProcess(argv, 0, report, "terminal diagnostic")

    adapter = adapter_with_executable(runner)
    actions = adapter.plan([LaunchItem("a", tmp_path, None), LaunchItem("b", tmp_path, None)])
    outcomes = adapter.execute(actions, "attempt-a")

    assert [outcome.item_id for outcome in outcomes] == ["a", "b"]
    assert outcomes[0].kind is OutcomeKind.SUCCESS
    assert outcomes[1].kind is OutcomeKind.UNCERTAIN
    assert "uncertain" in outcomes[1].message


def test_unconfirmed_new_window_does_not_send_tabs_to_an_ambient_window(tmp_path: Path) -> None:
    calls = []

    def runner(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, SERVICE, "")

    adapter = adapter_with_executable(runner)
    actions = adapter.plan([LaunchItem("a", tmp_path, None), LaunchItem("b", tmp_path, None)])
    outcomes = adapter.execute(actions, "attempt-a")

    assert [(outcome.item_id, outcome.kind) for outcome in outcomes] == [
        ("a", OutcomeKind.UNCERTAIN), ("b", OutcomeKind.SKIP),
    ]
    assert len(calls) == 1 and "--window" in calls[0]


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
    action = GnomeTerminalAdapter(lambda _: None).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]

    assert action.argv == ()
    assert action.level is RestorationLevel.UNAVAILABLE
    assert action.warnings == ("terminal executable unavailable",)


def test_execute_records_success_without_opening_terminal(tmp_path: Path) -> None:
    calls: list[tuple[str, ...]] = []

    def runner(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return subprocess.CompletedProcess(argv, 0, OPENED_TAB, "")

    action = adapter_with_executable(runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcomes = adapter_with_executable(runner).execute([action], "attempt-a")

    assert calls == [(action.argv, {"timeout": DEFAULT_LAUNCH_TIMEOUT})]
    assert outcomes[0].item_id == "item-a"
    assert outcomes[0].kind is OutcomeKind.SUCCESS
    assert outcomes[0].message == "tab opened"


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
    assert outcome.item_id == "item-a"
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
    assert outcome.item_id == "item-a"
    assert "unavailable" in outcome.message


def test_execute_skips_preplanned_unavailable_action(tmp_path: Path) -> None:
    def runner(argv, **kwargs):
        raise AssertionError("runner must not be called")

    action = GnomeTerminalAdapter(lambda _: None, runner=runner).plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    outcome = GnomeTerminalAdapter(lambda _: None, runner=runner).execute(
        [action], "attempt-a"
    )[0]

    assert outcome.kind is OutcomeKind.SKIP
    assert outcome.item_id == "item-a"
    assert "unavailable" in outcome.message


def test_execute_maps_timeout_to_uncertain_launch(tmp_path: Path) -> None:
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
    assert outcome.item_id == "item-a"
    assert "uncertain" in outcome.message
    assert secret not in outcome.message


def test_execute_uses_subprocess_run_with_shell_disabled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def fake_run(argv, **kwargs):
        calls.append((tuple(argv), kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    adapter = GnomeTerminalAdapter(lambda _: EXECUTABLE)
    action = adapter.plan(
        [LaunchItem("item-a", tmp_path, None)]
    )[0]
    adapter.execute([action], "attempt-a")

    assert calls == [
        (
            action.argv,
            {
                "shell": False,
                "text": True,
                "capture_output": True,
                "timeout": DEFAULT_LAUNCH_TIMEOUT,
            },
        )
    ]


def test_commands_only_native_resume_keeps_literal_arguments_without_bash_startup(tmp_path, monkeypatch):
    import json
    import os
    from termrecall.installer_contract import resolve_lifecycle_paths
    from tests.lifecycle.test_cli import _install_prior

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for key in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(key, raising=False)
    paths = resolve_lifecycle_paths(os.environ, home)
    _install_prior(paths, bash=False, autostart=False)
    paths.bashrc.write_text("touch \"$HOME/startup-ran\"\n")
    program = tmp_path / "pi"
    # Record whether ~/.bashrc had run by the time the native command started.
    program.write_text(
        f"#!{sys.executable}\nimport json, os, sys\nprint(json.dumps(sys.argv[1:]), flush=True)\n"
        "open(os.path.join(os.environ['HOME'], 'seen'), 'w').write(str(os.path.exists(os.path.join(os.environ['HOME'], 'startup-ran'))))\n"
    )
    program.chmod(0o700)
    monkeypatch.setenv("PATH", os.pathsep.join((str(tmp_path), os.environ["PATH"])))
    native = ("pi", "--session", "path with 'quotes'", "", "$1", "\n")
    adapter = GnomeTerminalAdapter(lambda name: "/bin/true" if name == "gnome-terminal" else shutil.which(name))
    action, = adapter.plan((LaunchItem("native", tmp_path, None, native),))
    # The tab ends in an interactive shell (which does read ~/.bashrc); EOF on stdin ends it.
    child = subprocess.run(
        action.argv[action.argv.index("--") + 1:], capture_output=True, text=True, check=True,
        stdin=subprocess.DEVNULL,
    )
    assert json.loads(child.stdout.splitlines()[0]) == list(native[1:])
    assert (home / "seen").read_text() == "False"  # startup files did not run before the command
