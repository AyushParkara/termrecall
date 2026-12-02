# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the real generated wrapper under bash and check what the tab does after the command ends."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from termrecall.adapters.base import _COMMAND_WRAPPER

# A fake "interactive shell" is not needed: the wrapper ends in ``exec bash -i``,
# which reads commands from stdin.  Feeding ``pwd; exit 7`` proves the fallback
# shell was reached, in which directory, and that it is interactive.
SHELL_INPUT = "echo FALLBACK-REACHED; pwd; exit 7\n"


def run_wrapper(argv: list[str], cwd: Path, *, wrapper: str = _COMMAND_WRAPPER) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", wrapper, "bash", *argv],
        input=SHELL_INPUT, text=True, capture_output=True, cwd=cwd, timeout=20,
        env={**os.environ, "HOME": str(cwd), "PS1": "", "HISTFILE": "/dev/null"},
    )


def test_fallback_shell_reached_after_successful_command(tmp_path: Path) -> None:
    result = run_wrapper(["printf", "%s", "done"], tmp_path)
    assert result.stdout.startswith("done")
    assert "FALLBACK-REACHED" in result.stdout
    assert str(tmp_path) in result.stdout  # same directory
    assert result.returncode == 7  # the fallback shell is what exited


def test_fallback_shell_reached_after_failing_command_and_reports_status(tmp_path: Path) -> None:
    result = run_wrapper(["sh", "-c", "exit 3"], tmp_path)
    assert "FALLBACK-REACHED" in result.stdout
    assert "status 3" in result.stderr


def test_fallback_shell_reached_when_command_is_missing(tmp_path: Path) -> None:
    result = run_wrapper(["definitely-not-a-command-termrecall"], tmp_path)
    assert "FALLBACK-REACHED" in result.stdout
    assert "status 127" in result.stderr


def test_successful_command_prints_no_status_note(tmp_path: Path) -> None:
    assert "status" not in run_wrapper(["true"], tmp_path).stderr


NASTY_ARGS = [
    "has space",
    "dollar $HOME $(echo injected) `echo injected`",
    "it's \"quoted\"",
    "multi\nline",
    "; touch INJECTED #",
    "*",
    "-n",
]


def test_arguments_reach_command_verbatim_and_nothing_is_evaluated(tmp_path: Path) -> None:
    # printf '<%s>' prints each argv element exactly; a shell re-parse would alter them.
    result = run_wrapper(["printf", "<%s>", *NASTY_ARGS], tmp_path)
    expected = "".join(f"<{arg}>" for arg in NASTY_ARGS)
    assert result.stdout.startswith(expected)
    assert not (tmp_path / "INJECTED").exists()


def _spawn(ready_command: tuple[str, ...], cwd: Path) -> subprocess.Popen[str]:
    """Start the wrapper in its own session with default SIGINT/SIGHUP handling.

    Jobs started with ``&``/``nohup`` (CI, shells running the suite in the
    background) inherit those signals as ignored, which would make the signal
    tests hang; a terminal never starts a tab that way.
    """
    reset = "import os, signal, sys; [signal.signal(s, signal.SIG_DFL) for s in (signal.SIGINT, signal.SIGHUP)]; os.execvp(sys.argv[1], sys.argv[1:])"
    return subprocess.Popen(
        [sys.executable, "-c", reset, "bash", "-c", _COMMAND_WRAPPER, "bash", *ready_command],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=cwd, start_new_session=True,
    )


def _sleeper(ready: Path) -> tuple[str, ...]:
    # One process that is the whole command: it announces readiness and sleeps,
    # so a signal can never land between two children of an intermediate shell.
    code = "import pathlib, sys, time; pathlib.Path(sys.argv[1]).touch(); time.sleep(60)"
    return (sys.executable, "-c", code, str(ready))


def test_sigint_stops_command_but_keeps_the_tab_open(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    proc = _spawn(_sleeper(ready), tmp_path)
    deadline = time.monotonic() + 10
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists()
    os.killpg(proc.pid, signal.SIGINT)  # what Ctrl-C does: whole foreground group
    out, err = proc.communicate(SHELL_INPUT, timeout=20)
    assert "FALLBACK-REACHED" in out
    assert "status 130" in err


def test_sighup_ends_the_tab_instead_of_starting_a_shell(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    proc = _spawn(_sleeper(ready), tmp_path)
    deadline = time.monotonic() + 10
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    os.killpg(proc.pid, signal.SIGHUP)  # terminal closed
    out, _ = proc.communicate(timeout=20)
    assert "FALLBACK-REACHED" not in out
    assert proc.returncode != 0


def test_wrapper_uses_external_programs_and_preserves_the_working_directory(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    (tmp_path / ".sudo_as_admin_successful").touch()
    result = run_wrapper(["cd", str(other)], tmp_path)
    assert result.stdout.splitlines()[-2:] == ["FALLBACK-REACHED", str(tmp_path)]
    assert "status 127" in result.stderr
