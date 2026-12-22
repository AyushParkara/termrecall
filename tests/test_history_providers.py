# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from termrecall.backends import candidates_from_timestamp
from termrecall.cli import run
from termrecall.model import Outcome, OutcomeKind
from termrecall.sessions import configured_history, list_sessions
from termrecall.smart_restore import launch_history, prepare_history


class HistoryProviderTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.home), "XDG_CONFIG_HOME": ""}))
        self.executable = self.home / "custom harness"
        self.executable.touch(mode=0o700)
        self.catalog = self.home / "sessions.json"
        self.config = self.home / ".config/termrecall/providers.toml"
        self.config.parent.mkdir(parents=True)
        self.cwd = self.home / "example project"
        self.cwd.mkdir()
        self.rows = [
            {"id": "same-id", "cwd": str(self.cwd), "store": store, "title": f"Project {store}"}
            for store in ("personal", "work")
        ]
        self.write_catalog(self.rows)
        self.config.write_text(self.definition("example", self.catalog), encoding="utf-8")
        self.config.chmod(0o600)

    def definition(self, name, catalog):
        return (
            '[[provider]]\n'
            f'id = {json.dumps(name)}\n'
            f'catalog = {json.dumps(str(catalog))}\n'
            f'executable = {json.dumps(str(self.executable))}\n'
            'args = ["--profile", "{store}", "resume", "{session_id}"]\n'
        )

    def write_catalog(self, rows):
        self.catalog.write_text(json.dumps({"version": 1, "sessions": rows}), encoding="utf-8")
        self.catalog.chmod(0o600)

    def test_configured_harness_uses_normal_catalog_and_literal_launch(self):
        with patch("subprocess.Popen", side_effect=AssertionError("discovery started a program")):
            rows = list_sessions("example", home=lambda: self.home)
            choices = candidates_from_timestamp(self.home)
        self.assertEqual({row.store for row in rows}, {"personal", "work"})
        self.assertEqual(len({row.item_id for row in choices}), 2)
        work = next(row for row in choices if row.store == "work")
        adapter = Mock(supports_native_argv=True)
        adapter.execute.return_value = (Outcome(work.item_id, OutcomeKind.SUCCESS, "opened"),)
        with patch("termrecall.smart_restore.create_history_adapter", return_value=adapter) as create:
            outcomes = launch_history(prepare_history((work,)), terminal="alacritty")
        create.assert_called_once_with("alacritty")
        self.assertEqual(outcomes[0].kind, OutcomeKind.SUCCESS)
        (launch,), = adapter.plan.call_args.args
        self.assertEqual(launch.native_argv, (str(self.executable), "--profile", "work", "resume", "same-id"))
        self.assertIsNone(launch.approved_command)

    def test_changed_catalog_after_review_does_not_launch(self):
        selected = prepare_history(candidates_from_timestamp(self.home))
        self.write_catalog([])
        adapter = Mock(supports_native_argv=True)
        with patch("termrecall.smart_restore.create_history_adapter", return_value=adapter):
            outcomes = launch_history(selected, terminal="alacritty")
        self.assertEqual([outcome.kind for outcome in outcomes], [OutcomeKind.SKIP, OutcomeKind.SKIP])
        adapter.plan.assert_not_called()

    def test_bad_provider_does_not_hide_good_rows_or_supply_launch_arguments(self):
        bad = self.home / "bad.json"
        bad.write_text(json.dumps({"version": 1, "sessions": [{**self.rows[0], "argv": ["ignored"]}]}))
        bad.chmod(0o600)
        self.config.write_text(self.definition("native-copy", bad) + self.definition("example", self.catalog))
        rows, statuses = configured_history(self.home)
        self.assertEqual([row.tool for row in rows], ["example", "example"])
        self.assertIn("session rows support", statuses["native-copy"])
        self.assertIn("2 imported", statuses["example"])

    def test_provider_status_and_extra_process_option_from_cli(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        self.assertEqual(run(["providers"], io.StringIO(), stdout, stderr), 0)
        self.assertIn("example · 2 imported session(s)", stdout.getvalue())
        with patch("termrecall.agent_inventory.live_agent_instances", return_value=()) as inventory:
            self.assertEqual(run(["agents", "--process-name", "my-agent"], io.StringIO(), stdout, stderr), 0)
        inventory.assert_called_once_with(extra_process_names=["my-agent"])

    def test_metadata_only_provider_offers_the_recorded_directories(self):
        self.config.write_text(f'[[provider]]\nid="example"\ncatalog={json.dumps(str(self.catalog))}\n')
        candidates = candidates_from_timestamp(self.home)
        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(not item.command for item in prepare_history(candidates)))
        _, status = configured_history(self.home)
        self.assertIn("directory only", status["example"])


if __name__ == "__main__":
    unittest.main()
