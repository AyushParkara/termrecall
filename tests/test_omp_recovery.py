# SPDX-License-Identifier: GPL-3.0-or-later
import json
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from termrecall.adapters.base import LaunchAction, LaunchItem
from termrecall.classifier import classify_command
from termrecall.model import OmpBinding, ProcessIdentity, RestorationLevel, ShellRecord, Snapshot, snapshot_from_dict, snapshot_to_dict
from termrecall.omp_capture import resolve_bound_omp
from termrecall.protocol import PiSessionRequest, decode_request, encode_request
from termrecall.recovery import bound_agent_argv, build_attempt, reconcile, record_from_workspace
from termrecall.server import TermRecallServer
from termrecall.state import EngineState, bind_pi_session
from termrecall.processes import ProcessProbe, ProcessStatus


class OmpRecoveryTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.home = Path(work.name)
        self.cwd = self.home / 'project'
        self.cwd.mkdir()
        self.transcript = self.home / '.omp/profiles/work/agent/sessions/project/work.jsonl'
        self.transcript.parent.mkdir(parents=True)
        self.binding = OmpBinding('aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa', str(self.transcript))
        self.header = {'type': 'session', 'version': 3, 'id': self.binding.session_id, 'cwd': str(self.cwd)}
        self.transcript.write_text('{"type":"title"}\n' + json.dumps(self.header) + '\n')
        self.shell = ShellRecord('shell-omp-fixture-work', ProcessIdentity('old', 41, 42), 'kitty', str(self.cwd), 1,
                                 classify_command('omp --profile work', 3).record, None)
        self.snapshot = Snapshot(1, 1, 42., (self.shell,))

    def test_native_approval_after_prior_boot_and_round_trip(self):
        request = PiSessionRequest(self.shell.shell_id, 3, self.binding, 'omp')
        request = decode_request(encode_request(request))
        state = bind_pi_session(EngineState(self.snapshot, {}, 1), request)
        snapshot = snapshot_from_dict(snapshot_to_dict(state.snapshot))
        workspace = reconcile(snapshot, 'new', lambda _: self.fail('prior boot should not inspect live PIDs'), self.home)
        record = record_from_workspace(workspace, snapshot)
        item_ids = (record.items[0].item_id,)
        planned = []

        class Adapter:
            supports_native_argv = True
            name = 'kitty'

            def plan(self, items):
                planned.extend(items)
                return ()

        for approved in (set(), set(item_ids)):
            build_attempt(record, item_ids, approved, Adapter(), lambda name: name, home=self.home)
        self.assertIsNone(planned[0].native_argv)
        self.assertEqual(planned[1].native_argv, ('omp', '--profile', 'work', '--resume', str(self.transcript)))
        self.assertEqual(planned[1].cwd, self.cwd)
        self.assertEqual(bound_agent_argv(snapshot.shells[0], 'pi', self.home), ())

    def test_reject_stale_and_wrong_reporter(self):
        state = EngineState(self.snapshot, {}, 1)
        for tool, sequence in [('omp', 2), ('pi', 3)]:
            with self.assertRaises(ValueError):
                bind_pi_session(state, PiSessionRequest(self.shell.shell_id, sequence, None, tool))
        state = bind_pi_session(state, PiSessionRequest(self.shell.shell_id, 3, self.binding, 'omp'))
        state = bind_pi_session(state, PiSessionRequest(self.shell.shell_id, 3, None, 'omp'))
        self.assertIsNone(state.snapshot.shells[0].omp_binding)

    def test_reject_changed_header_cwd_or_symlink(self):
        for field, value in [('cwd', str(self.home)), ('version', 2), ('version', 3.0), ('id', 'wrong')]:
            self.transcript.write_text(json.dumps(self.header | {field: value}) + '\n')
            self.assertEqual(resolve_bound_omp(self.binding, self.home, self.cwd), ())
        self.transcript.write_text(json.dumps(self.header) + '\n')
        other = self.transcript.with_name('linked.jsonl')
        other.symlink_to(self.transcript)
        self.assertEqual(resolve_bound_omp(OmpBinding(self.binding.session_id, str(other)), self.home, self.cwd), ())

    def test_reject_transcript_through_symlinked_session_directory(self):
        other = self.transcript.parent.with_name('linked-project')
        other.symlink_to(self.transcript.parent, target_is_directory=True)
        aliased = OmpBinding(self.binding.session_id, str(other / self.transcript.name))
        self.assertEqual(resolve_bound_omp(aliased, self.home, self.cwd), ())

    def test_bound_transcript_disappearing_does_not_offer_an_alternate(self):
        other_id = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'
        other = self.transcript.with_name('alternate.jsonl')
        other.write_text(json.dumps(self.header | {'id': other_id}) + '\n')
        state = bind_pi_session(
            EngineState(self.snapshot, {}, 1), PiSessionRequest(self.shell.shell_id, 3, self.binding, 'omp'),
        )
        snapshot = state.snapshot
        workspace = reconcile(snapshot, 'new', lambda _: self.fail('unexpected PID probe'), self.home)
        item, = workspace.items
        record = record_from_workspace(workspace, snapshot)
        selected = (item.item_id,)
        adapter = Mock()
        adapter.name = 'kitty'
        adapter.supports_native_argv = True
        adapter.plan.return_value = ()

        before = TermRecallServer._recovery_view(item, self.home, supports_native_argv=True)
        self.assertEqual((before.bound_session_id, before.resume_session_count), (self.binding.session_id, 1))
        build_attempt(record, selected, set(selected), adapter, lambda name: name, home=self.home)
        adapter.plan.assert_called_once_with((LaunchItem(
            item.item_id, self.cwd, None, ('omp', '--profile', 'work', '--resume', str(self.transcript)),
        ),))

        # Move the exact file out of the store without deleting the fixture or changing the saved binding.
        self.transcript.rename(self.home / 'moved.jsonl')
        self.assertFalse(self.transcript.exists())
        self.assertEqual(resolve_bound_omp(OmpBinding(other_id, str(other)), self.home, self.cwd),
                         ('omp', '--profile', 'work', '--resume', str(other)))
        self.assertEqual(bound_agent_argv(item.shell, 'omp', self.home), ())
        after = TermRecallServer._recovery_view(item, self.home, supports_native_argv=True)
        self.assertEqual((after.item_id, after.directory), (before.item_id, str(self.cwd)))
        self.assertEqual((after.bound_session_id, after.resume_session_count), ('', 0))
        self.assertFalse(after.replay_eligible)

        adapter.plan.reset_mock()
        _, actions = build_attempt(record, selected, set(selected), adapter, lambda name: name, home=self.home)
        adapter.plan.assert_called_once_with(())
        self.assertEqual(actions, (LaunchAction(
            selected, (), RestorationLevel.UNAVAILABLE, ('selected conversation unavailable',),
        ),))

        adapter.plan.reset_mock()
        build_attempt(record, selected, set(), adapter, lambda name: name, home=self.home)
        adapter.plan.assert_called_once_with((LaunchItem(item.item_id, self.cwd, None),))

    def test_saved_history_keeps_the_same_native_id_in_each_profile(self):
        from termrecall.backends import candidates_from_timestamp

        default_file = self.home / '.omp/agent/sessions/project/session with spaces.jsonl'
        default_file.parent.mkdir(parents=True)
        default_file.write_text(json.dumps(self.header | {'title': 'Default session'}) + '\n')
        self.transcript.write_text(
            '{"type":"title","title":"Work session"}\n' + json.dumps(self.header) + '\n'
        )
        with patch('termrecall.backends.shutil.which', return_value='/bin/omp'), patch(
            'termrecall.adapters.resume.find_resume_adapter', side_effect=AssertionError('unexpected probe'),
        ):
            results = candidates_from_timestamp(self.home)
        candidates = {candidate.store: candidate for candidate in results}
        self.assertEqual(set(candidates), {'default', 'work'})
        self.assertNotEqual(candidates['default'].item_id, candidates['work'].item_id)
        for profile, path in [('default', default_file), ('work', self.transcript)]:
            candidate = candidates[profile]
            self.assertEqual(candidate.session_id, self.binding.session_id)
            self.assertEqual(candidate.source_path, str(path))
            self.assertEqual(shlex.split(candidate.resume_command), ['omp', '--profile', profile, '--resume', str(path)])
        self.assertEqual(candidates['default'].title, 'Default session')
        self.assertEqual(candidates['work'].title, 'Work session')

    def test_saved_history_rejects_symlinks_and_unsupported_headers(self):
        from termrecall.sessions import list_sessions

        self.transcript.with_name('linked.jsonl').symlink_to(self.transcript)
        self.transcript.with_name('old.jsonl').write_text(json.dumps(self.header | {'version': 2}) + '\n')
        alias = self.transcript.parent.with_name('aliased')
        alias.symlink_to(self.transcript.parent, target_is_directory=True)
        records = list_sessions(home=lambda: self.home)
        self.assertEqual([(record.tool, record.source_path) for record in records], [
            ('omp', str(self.transcript)),
        ])

    def test_ordinary_apps_require_separate_approval(self):
        from dataclasses import replace
        for app in ('btop', 'ncdu'):
            shell = replace(self.shell, command=classify_command(app, 3).record)
            snapshot = replace(self.snapshot, shells=(shell,))
            workspace = reconcile(snapshot, 'new', lambda _: ProcessProbe(ProcessStatus.DEAD), self.home)
            record = record_from_workspace(workspace, snapshot)
            item_ids = (record.items[0].item_id,)
            planned = []

            class Adapter:
                name = 'kitty'

                def plan(self, items):
                    planned.extend(items)
                    return ()

            for approved in (set(), set(item_ids)):
                build_attempt(record, item_ids, approved, Adapter(), lambda name: name, home=self.home)
            self.assertIsNone(planned[0].approved_command)
            self.assertEqual(planned[1].approved_command, app)
