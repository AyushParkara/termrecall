# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.gnome import GnomeTerminalAdapter
from termrecall.model import OutcomeKind

pytestmark = pytest.mark.desktop


def _desktop_ready() -> bool:
    return (
        os.environ.get("TERMRECALL_DESKTOP_TEST") == "1"
        and os.environ.get("XDG_CURRENT_DESKTOP", "").casefold() == "x-cinnamon"
        and bool(os.environ.get("DISPLAY"))
        and all(shutil.which(tool) for tool in ("gnome-terminal", "wmctrl", "xdotool"))
    )


def _run(*argv: str) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=10).stdout


def _windows() -> dict[int, str]:
    return {int(window.split()[0], 16): window for window in _run("wmctrl", "-l").splitlines()}


def _wait_until(condition, description: str):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(0.05)
    pytest.fail(f"timed out waiting for {description}")


def _read_report(path: Path) -> dict[str, object]:
    _wait_until(path.is_file, path.name)
    return json.loads(path.read_text())


@pytest.mark.skipif(
    not _desktop_ready(), reason="requires isolated Cinnamon desktop opt-in, wmctrl, and xdotool"
)
def test_gnome_places_three_distinct_tabs_in_one_new_window(tmp_path: Path) -> None:
    nonce = f"termrecall-{uuid.uuid4().hex[:8]}"
    project_dir, idle_dir = tmp_path / "shared project", tmp_path / "idle worktree"
    project_dir.mkdir()
    idle_dir.mkdir()
    helper = tmp_path / "report.py"
    helper.write_text(
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        "report, release, title, *argv = sys.argv[1:]\n"
        "data = {'cwd': os.getcwd(), 'title': title, 'argv': argv,\n"
        "        'screen': os.environ['GNOME_TERMINAL_SCREEN']}\n"
        "print(f'\\x1b]0;{title}\\x07', end='', flush=True)\n"
        "path = Path(report)\n"
        "pending = path.with_suffix('.pending')\n"
        "pending.write_text(json.dumps(data))\n"
        "pending.replace(path)\n"
        "deadline = time.monotonic() + 60\n"
        "while not Path(release).exists() and time.monotonic() < deadline:\n"
        "    time.sleep(0.05)\n"
    )
    release = tmp_path / "release"

    def command(name: str, args: tuple[str, ...] = ()) -> tuple[str, ...]:
        return (
            sys.executable, str(helper), str(tmp_path / f"{name}.json"), str(release), f"{nonce}-{name}", *args,
        )

    before = _windows()
    _run("gnome-terminal", "--window", "--", *command("existing"))
    try:
        baseline = _wait_until(
            lambda: (windows if len(windows := _windows()) == len(before) + 1 else None),
            "pre-existing terminal window",
        )
        old_window, = baseline.keys() - before.keys()
        existing_report = _read_report(tmp_path / "existing.json")
        first_args = ("--session", "pi-session-a", "space and 'quotes'", "", "$HOME", "--tab")
        last_args = ("--session", "pi-session-b", "line\nfeed", "#literal", r"a\b", 'both "quotes"')
        adapter = GnomeTerminalAdapter(shutil.which)
        actions = adapter.plan((
            LaunchItem("first", project_dir, None, native_argv=command("first", first_args)),
            LaunchItem("idle", idle_dir, None),
            LaunchItem("last", project_dir, None, native_argv=command("last", last_args)),
        ))
        outcomes = adapter.execute(actions, "desktop-acceptance")
        assert [(outcome.item_id, outcome.kind, outcome.message) for outcome in outcomes] == [
            (name, OutcomeKind.SUCCESS, "tab opened") for name in ("first", "idle", "last")
        ]
        after = _wait_until(
            lambda: (windows if len(windows := _windows()) == len(baseline) + 1 else None),
            "one additional window for the three tabs",
        )
        window, = after.keys() - baseline.keys()
        assert baseline.keys() <= after.keys()

        def active_title() -> str:
            return _run("xdotool", "getwindowname", str(window)).strip()

        first_report = _read_report(tmp_path / "first.json")
        last_report = _read_report(tmp_path / "last.json")
        first_title, last_title, idle_title = (f"{nonce}-{name}" for name in ("first", "last", "idle"))
        _run("xdotool", "windowactivate", "--sync", str(window))

        def next_tab() -> str:
            previous = active_title()
            _run("xdotool", "key", "--clearmodifiers", "ctrl+Page_Down")
            return _wait_until(lambda: (title if (title := active_title()) != previous else None), "tab switch")

        for _ in range(3):
            if active_title() == first_title:
                break
            next_tab()
        assert active_title() == first_title
        assert next_tab() not in {first_title, last_title}

        # Exercise the actual idle shell created by the adapter. The probe is
        # only typed once the middle tab has been selected in the new window.
        _run("xdotool", "type", "--clearmodifiers", shlex.join(command("idle")))
        _run("xdotool", "key", "Return")
        idle_report = _read_report(tmp_path / "idle.json")
        _wait_until(lambda: active_title() == idle_title, "idle tab probe title")
        assert next_tab() == last_title
        assert next_tab() == first_title
        assert _run("xdotool", "getwindowname", str(old_window)).strip() == existing_report["title"]
        assert _windows().keys() == after.keys()

        for report, cwd, title, args in (
            (first_report, project_dir, first_title, first_args),
            (idle_report, idle_dir, idle_title, ()),
            (last_report, project_dir, last_title, last_args),
        ):
            assert report["cwd"] == str(cwd)
            assert report["title"] == title
            assert report["argv"] == list(args)
        assert len({report["screen"] for report in (existing_report, first_report, idle_report, last_report)}) == 4
    finally:
        release.touch()
