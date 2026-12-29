# SPDX-License-Identifier: GPL-3.0-or-later
import json
from pathlib import Path
import tempfile
import unittest

from termrecall.model import (
    Outcome, OutcomeKind, ProcessIdentity, RecoveryItemRecord, RecoveryRecord, RestoreAttempt, ShellRecord,
)
from termrecall.store import SnapshotStore, UnwritableStateError


class RecoveryStateCompatibilityTests(unittest.TestCase):
    def test_forward_fields_protect_recovery_and_resolution_markers(self):
        for discard in (False, True):
            with self.subTest(discard=discard), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)
                shell = ShellRecord("shell-fixture", ProcessIdentity("boot", 101, 1),
                                    "kitty", tmp, 0, None, None)
                item = RecoveryItemRecord("item-fixture", shell, "same_boot_dead")
                item_ids = (item.item_id,)
                workspace = "workspace-fixture"
                outcome = Outcome(item.item_id, OutcomeKind.SUCCESS, "opened")
                attempt = RestoreAttempt("attempt-fixture", workspace, item_ids, (), (outcome,))
                record = RecoveryRecord(1, workspace, 1, 1.0, (item,), (attempt,), item_ids)
                with SnapshotStore(state) as store:
                    store.write_recovery(record)
                    path = state / "recovery.json"
                    payload = json.loads(path.read_bytes())
                    payload["future_metadata"] = {"retained": True}
                    raw = json.dumps(payload).encode()
                    path.write_bytes(raw)
                    names = {entry.name for entry in state.iterdir()}

                    self.assertEqual(store.load_recovery(), record)
                    with self.assertRaises(UnwritableStateError):
                        store.complete_or_discard(record.workspace_id, discard=discard)
                    self.assertEqual(path.read_bytes(), raw)
                    self.assertEqual({entry.name for entry in state.iterdir()}, names)
