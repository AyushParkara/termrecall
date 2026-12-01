# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import io
import sys
from types import ModuleType

import pytest

from termrecall import cli
from termrecall.protocol import RestoreListResponse


@pytest.mark.parametrize("arguments, workspace", [([], False), (["--workspace"], True)])
def test_gui_command_selects_requested_initial_view(monkeypatch, arguments, workspace):
    gui = ModuleType("termrecall.gui")
    shown = []

    def run_gui(*, workspace_first):
        shown.append(workspace_first)
        return 0

    gui.run_gui = run_gui
    monkeypatch.setitem(sys.modules, "termrecall.gui", gui)
    assert cli.run(["gui", *arguments], io.StringIO(), io.StringIO(), io.StringIO()) == 0
    assert shown == [workspace]


def test_gui_app_entry_uses_current_environment_without_starting_a_window(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(cli.sys, "executable", '/opt/Private tools/python 3')
    stdout = io.StringIO()
    assert cli.run(["gui", "--print-launcher"], io.StringIO(), stdout, io.StringIO()) == 0
    assert 'Exec="/opt/Private tools/python 3" -m termrecall gui\n' in stdout.getvalue()
    assert "Terminal=false\n" in stdout.getvalue()


@pytest.mark.asyncio
@pytest.mark.parametrize("gui_exit, fallback", [(0, False), (3, True)])
async def test_opt_in_gui_chooser_falls_back_only_if_gui_unavailable(monkeypatch, gui_exit, fallback):
    starts = []

    class Process:
        def __init__(self, exit_code):
            self.exit_code = exit_code

        async def wait(self):
            return self.exit_code

    async def start(*args, **kwargs):
        starts.append(args)
        return Process(gui_exit if args[0] == sys.executable else 0)

    monkeypatch.setenv("TERMRECALL_LOGIN_GUI", "1")
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/bin/gnome-terminal" if name == "gnome-terminal" else None)
    monkeypatch.setattr(cli.asyncio, "create_subprocess_exec", start)

    await cli._production_chooser(RestoreListResponse(None, (), ()))

    assert starts[0] == (sys.executable, "-m", "termrecall", "gui", "--workspace")
    assert [args[0] for args in starts[1:]] == (["/bin/gnome-terminal"] if fallback else [])
