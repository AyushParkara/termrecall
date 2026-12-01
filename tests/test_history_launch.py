# SPDX-License-Identifier: GPL-3.0-or-later

from termrecall import smart_restore
from termrecall.backends import RestoreCandidate
from termrecall.model import Outcome, OutcomeKind


def candidate(identifier, tool, directory, command=""):
    return RestoreCandidate(identifier, tool, f"saved-{identifier}", str(directory), "", "", "",
                            command, "timestamp")


def test_prepare_history_keeps_full_action_and_excludes_missing_directory(tmp_path):
    codex = candidate("one", "codex", tmp_path, "codex resume saved-one")
    missing = candidate("two", "codex", tmp_path / "missing", "codex resume saved-two")

    prepared = smart_restore.prepare_history([codex, missing])

    assert len(prepared) == 1
    item, = prepared
    assert item.candidate == codex
    assert item.directory == tmp_path
    assert item.action == "Resume codex saved-one"
    shell, = smart_restore.prepare_history([codex], directory_only=True)
    assert shell.command is None
    assert shell.action == "Open directory only for codex saved-one"


def test_history_launch_rechecks_reviewed_items_and_returns_one_outcome_each(tmp_path, monkeypatch):
    selected = tmp_path / "selected"
    selected.mkdir()
    reviewed = smart_restore.prepare_history([
        candidate("missing", "codex", selected, "codex resume saved-missing"),
        candidate("stale", "pi", tmp_path, "pi --session saved-stale"),
        candidate("keep", "codex", tmp_path, "codex resume saved-keep"),
    ])
    selected.rmdir()
    monkeypatch.setattr(smart_restore, "pi_file_matches", lambda *_: False)
    monkeypatch.setattr(smart_restore, "detect_adapter", lambda: "gnome-terminal")

    class Adapter:
        def plan(self, items):
            only, = items
            assert only.native_argv == ("codex", "resume", "saved-keep")
            return items

        def execute(self, actions, attempt_id):
            return tuple(Outcome(item.item_id, OutcomeKind.SUCCESS, "tab opened") for item in actions)

    monkeypatch.setattr(smart_restore, "create_adapter", lambda _: Adapter())

    outcomes = smart_restore.launch_history(reviewed)

    assert [(item.item_id, item.kind) for item in outcomes] == [
        ("missing", OutcomeKind.SKIP), ("stale", OutcomeKind.SKIP), ("keep", OutcomeKind.SUCCESS),
    ]
