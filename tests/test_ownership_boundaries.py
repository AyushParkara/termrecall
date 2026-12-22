# SPDX-License-Identifier: GPL-3.0-or-later
"""Ownership boundaries: authoritative or explicitly partial, never guessed.

Covers the acceptance cases from the portable-workspace roadmap: IDE-integrated
PTY, detached/reattached mux, unknown emulator, wrapper/renamed process,
headless worker, background job and pipeline, reparented worker and recycled
PID, SSH/container boundary, unreadable metadata, missing project/store/
provider, and repeated restore without duplicate instances.
"""

import errno
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.cli import run
from termrecall import ownership
from termrecall.ownership import (
    Authority, Boundary, Continuity, IdentityBasis, InstanceIdentity, OwnershipKind,
    ProviderReference, ReadState, ReopenOffer, classify, classify_recorded,
    collect_linux_facts, continuity_for, live_ownership, plan_reopen,
    previous_instance_starts,
)

BOOT = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
OTHER_BOOT = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'
OBSERVER_NS = 'pid:[4026531836]'
CONTAINER_NS = 'pid:[4026539999]'


def _scratch_root() -> str | None:
    """Prefer a private scratch directory; fall back to the system temp root."""
    try:
        path = Path('/tmp/tr-lane-ownership-tmp')
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    return str(path)


_SCRATCH = _scratch_root()


class ProcTree:
    """A disposable fake process filesystem with consistent TTY foreground groups."""

    def __init__(self, case: unittest.TestCase):
        directory = tempfile.TemporaryDirectory(dir=_SCRATCH)
        case.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'self' / 'ns').mkdir(parents=True)
        self.set_observer_namespaces(OBSERVER_NS, 'mnt:[4026531836]')

    def set_observer_namespaces(self, pid_ns: str | None, mnt_ns: str | None) -> None:
        for name, value in (('pid', pid_ns), ('mnt', mnt_ns)):
            link = self.root / 'self' / 'ns' / name
            if link.is_symlink() or link.exists():
                link.unlink()
            if value is not None:
                link.symlink_to(value)

    def process(self, pid, parent, name, exe, *, tty=0, session=None, group=None,
                foreground=None, start=None, pid_ns=OBSERVER_NS, mnt_ns='mnt:[4026531836]',
                exe_link=True, ns_links=True):
        path = self.root / str(pid)
        path.mkdir(exist_ok=True)
        (path / 'ns').mkdir(exist_ok=True)
        fields = [
            'S', str(parent),
            str(pid if group is None else group),
            str(pid if session is None else session),
            str(tty),
            str(-1 if foreground is None else foreground),
        ]
        fields += ['0'] * 13 + [str(pid * 10 if start is None else start)]
        (path / 'stat').write_text(f'{pid} ({name}) ' + ' '.join(fields), encoding='utf-8')
        if exe_link:
            link = path / 'exe'
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(exe)
        for name_, value in (('pid', pid_ns), ('mnt', mnt_ns)):
            link = path / 'ns' / name_
            if link.is_symlink() or link.exists():
                link.unlink()
            if ns_links and value is not None:
                link.symlink_to(value)
        return self

    def facts(self, *, boot_id=BOOT, names=None):
        return collect_linux_facts(os.getuid(), self.root, boot_id=boot_id, names=names)

    def rows(self, *, boot_id=BOOT, names=None, continuity=Continuity.UNKNOWN):
        return tuple(classify(facts, continuity=continuity) for facts in self.facts(boot_id=boot_id, names=names))

    def only(self, **kwargs):
        rows = self.rows(**kwargs)
        assert len(rows) == 1, rows
        return rows[0]


def terminal_session(tree: ProcTree, *, agent_pid=30, name='omp', exe='/usr/bin/omp',
                     parent_name='bash', parent_exe='/usr/bin/bash', terminal='kitty',
                     terminal_exe='/usr/bin/kitty', tty=1, foreground=30, start=None):
    """A terminal that runs one foreground agent on its own TTY."""
    tree.process(10, 1, terminal, terminal_exe)
    tree.process(20, 10, parent_name, parent_exe, tty=tty, session=20, group=20, foreground=foreground)
    tree.process(agent_pid, 20, name, exe, tty=tty, session=20, group=agent_pid,
                 foreground=foreground, start=start)
    return tree


class HostedPtyTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_ide_host_reports_host_and_tty_status_and_is_never_standalone(self):
        self.tree.process(10, 1, 't3code', '/opt/T3 Code/t3code')
        self.tree.process(20, 10, 'node', '/usr/bin/node', tty=1, session=20, group=20, foreground=30)
        self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30, foreground=30)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.HOSTED_PTY)
        self.assertNotEqual(row.kind, OwnershipKind.STANDALONE_TERMINAL)
        self.assertEqual(row.reopen, ReopenOffer.HOST_PROVIDER_ONLY)
        self.assertEqual(row.authority, Authority.AUTHORITATIVE)
        self.assertEqual(row.boundary, Boundary.SAME)
        joined = ' | '.join(row.evidence)
        self.assertIn('host evidence: T3 Code (executable path)', joined)
        self.assertIn('TTY status: 1', joined)
        self.assertIn('not a standalone terminal agent', row.reason)

    def test_host_recognized_only_by_executable_name_stays_partial(self):
        self.tree.process(10, 1, 'code', '/home/example/bin/code')
        self.tree.process(20, 10, 'bash', '/usr/bin/bash', tty=1, session=20, group=20, foreground=30)
        self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30, foreground=30)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.HOSTED_PTY)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertIn('host evidence: code (executable name)', ' | '.join(row.evidence))

    def test_hosted_pty_without_a_tty_still_reports_the_host(self):
        self.tree.process(10, 1, 't3code', '/opt/T3 Code (Beta)/t3code')
        self.tree.process(20, 10, 'node', '/usr/bin/node')
        self.tree.process(30, 20, 'omp', '/usr/bin/omp')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.HOSTED_PTY)
        self.assertIn('TTY status: no controlling TTY', ' | '.join(row.evidence))
        self.assertEqual(row.reopen, ReopenOffer.HOST_PROVIDER_ONLY)

    def test_unknown_host_providing_a_pty_is_never_reclassified_as_standalone(self):
        terminal_session(self.tree, terminal='new-host', terminal_exe='/opt/new-host')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNKNOWN_EMULATOR)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertEqual(row.reopen, ReopenOffer.NOT_OFFERED)
        self.assertIn('never reclassified as a standalone terminal', row.reason)


class MultiplexerTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_detached_session_is_kept_separate_from_the_terminal_that_displayed_it(self):
        self.tree.process(10, 1, 'kitty', '/usr/bin/kitty')
        self.tree.process(20, 10, 'tmux', '/usr/bin/tmux')
        self.tree.process(30, 20, 'omp', '/usr/bin/omp')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.MULTIPLEXER_SESSION)
        self.assertEqual(row.reopen, ReopenOffer.MULTIPLEXER_PROVIDER_ONLY)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertIn('separate from the terminal that last displayed it', row.reason)

    def test_attached_session_records_the_displaying_terminal_but_stays_separate(self):
        terminal_session(self.tree, parent_name='tmux', parent_exe='/usr/bin/tmux')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.MULTIPLEXER_SESSION)
        self.assertIn('a terminal in the same ancestry (kitty) displayed it', ' | '.join(row.evidence))

    def test_reattaching_from_another_terminal_does_not_create_a_second_instance(self):
        terminal_session(self.tree, parent_name='tmux', parent_exe='/usr/bin/tmux', terminal='kitty')
        attached = self.tree.only()
        other = ProcTree(self)
        terminal_session(other, parent_name='tmux', parent_exe='/usr/bin/tmux',
                         terminal='alacritty', terminal_exe='/usr/bin/alacritty')
        reattached = other.only()
        self.assertEqual(attached.instance, reattached.instance)
        self.assertEqual(attached.kind, reattached.kind)
        self.assertEqual(plan_reopen((attached, reattached)), plan_reopen((attached,)))


class IdentityAndAmbiguityTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_wrapper_and_renamed_processes_stay_partial_and_yield_no_command(self):
        terminal_session(self.tree, name='pi', exe='/usr/bin/node', agent_pid=30, foreground=30)
        self.tree.process(31, 20, 'codex', '/opt/custom/launcher', tty=1, session=20, group=31, foreground=31)
        wrapper, renamed = self.tree.rows()
        self.assertEqual((wrapper.identity, renamed.identity),
                         (IdentityBasis.NAME_HINT_ONLY, IdentityBasis.RENAMED))
        for row in (wrapper, renamed):
            self.assertEqual(row.authority, Authority.PARTIAL)
            self.assertIn(str(row.identity), row.reason)
            self.assertFalse(hasattr(row, 'command'))
            self.assertFalse(hasattr(row, 'argv'))

    def test_replaced_executable_on_disk_is_reported_as_uncertain(self):
        terminal_session(self.tree)
        link = self.tree.root / '30' / 'exe'
        link.unlink()
        link.symlink_to('/usr/bin/omp (deleted)')
        row = self.tree.only()
        self.assertEqual(row.identity, IdentityBasis.EXECUTABLE_REPLACED)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertIn('replaced or deleted on disk', ' | '.join(row.evidence))
        self.assertIn(str(IdentityBasis.EXECUTABLE_REPLACED), row.reason)

    def test_a_deleted_terminal_binary_is_still_recognized_as_the_terminal(self):
        terminal_session(self.tree)
        link = self.tree.root / '10' / 'exe'
        link.unlink()
        link.symlink_to('/usr/bin/kitty (deleted)')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.STANDALONE_TERMINAL)
        self.assertIn('terminal in ancestry: kitty', ' | '.join(row.evidence))

    def test_headless_worker_is_partial(self):
        self.tree.process(10, 1, 'kitty', '/usr/bin/kitty')
        self.tree.process(30, 10, 'claude', '/usr/bin/claude')
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.HEADLESS_WORKER)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertEqual(row.reopen, ReopenOffer.NOT_OFFERED)

    def test_background_job_is_not_the_tab_foreground(self):
        terminal_session(self.tree, foreground=30)
        self.tree.process(40, 20, 'codex', '/usr/bin/codex', tty=1, session=20, group=40, foreground=30)
        foreground, background = self.tree.rows()
        self.assertEqual(foreground.kind, OwnershipKind.STANDALONE_TERMINAL)
        self.assertEqual(background.kind, OwnershipKind.BACKGROUND_JOB)
        self.assertEqual(background.authority, Authority.PARTIAL)
        self.assertIn('not the tab foreground', background.reason)

    def test_pipeline_members_stay_separate_instances(self):
        terminal_session(self.tree, foreground=30)
        self.tree.process(31, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30, foreground=30)
        rows = self.tree.rows()
        self.assertEqual([row.instance.pid for row in rows], [30, 31])
        self.assertEqual(len({row.instance for row in rows}), 2)
        for row in rows:
            self.assertIn('observed members (pipeline or job)', ' | '.join(row.evidence))

    def test_two_tabs_with_the_same_app_stay_two_rows(self):
        terminal_session(self.tree)
        self.tree.process(11, 1, 'kitty', '/usr/bin/kitty')
        self.tree.process(21, 11, 'bash', '/usr/bin/bash', tty=2, session=21, group=21, foreground=41)
        self.tree.process(41, 21, 'omp', '/usr/bin/omp', tty=2, session=21, group=41, foreground=41)
        rows = self.tree.rows()
        self.assertEqual([row.instance.pid for row in rows], [30, 41])
        self.assertEqual({row.kind for row in rows}, {OwnershipKind.STANDALONE_TERMINAL})

    def test_authoritative_standalone_terminal_still_requires_a_provider_reference(self):
        terminal_session(self.tree)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.STANDALONE_TERMINAL)
        self.assertEqual(row.authority, Authority.AUTHORITATIVE)
        self.assertEqual(row.reopen, ReopenOffer.PROVIDER_REFERENCE_REQUIRED)
        entry, = plan_reopen((row,))
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)
        self.assertIsNone(entry.reference)

    def test_conflicting_foreground_reports_never_confirm_a_foreground_job(self):
        terminal_session(self.tree, foreground=30)
        # A second process on the same TTY reports a different foreground group.
        self.tree.process(40, 20, 'codex', '/usr/bin/codex', tty=1, session=20, group=40, foreground=40)
        rows = {row.instance.pid: row for row in self.tree.rows()}
        self.assertEqual(rows[30].kind, OwnershipKind.BACKGROUND_JOB)
        self.assertEqual(rows[40].kind, OwnershipKind.BACKGROUND_JOB)


class ReparentedAndRecycledTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_reparented_worker_reports_partial_with_a_concrete_reason(self):
        self.tree.process(30, 1, 'omp', '/usr/bin/omp', tty=1, session=30, group=30, foreground=30)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.REPARENTED)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertIn('no identifiable ancestry remains', row.reason)

    def test_vanished_parent_is_ancestry_loss_not_a_terminal_claim(self):
        terminal_session(self.tree)
        (self.tree.root / '20' / 'stat').unlink()
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.REPARENTED)
        self.assertIn('no longer visible', ' | '.join(row.evidence))
        self.assertNotEqual(row.kind, OwnershipKind.STANDALONE_TERMINAL)

    def test_recycled_ancestor_pid_discards_ancestry_evidence(self):
        self.tree.process(10, 1, 'kitty', '/usr/bin/kitty', start=900)
        self.tree.process(20, 10, 'bash', '/usr/bin/bash', tty=1, session=20, group=20,
                          foreground=30, start=800)
        self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30,
                          foreground=30, start=300)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.REPARENTED)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertIn('that PID was recycled', ' | '.join(row.evidence))

    def test_recycled_pid_never_inherits_the_previous_instance_identity(self):
        terminal_session(self.tree, start=999)
        previous = {30: 300}
        self.assertEqual(
            continuity_for(30, 999, previous, previous_boot_id=BOOT, current_boot_id=BOOT),
            Continuity.RECYCLED_PID,
        )
        row = self.tree.only(continuity=Continuity.RECYCLED_PID)
        self.assertEqual(row.kind, OwnershipKind.RECYCLED_PID)
        self.assertEqual(row.authority, Authority.PARTIAL)
        self.assertEqual(row.reopen, ReopenOffer.NOT_OFFERED)
        self.assertEqual(row.instance.start_time, 999)
        self.assertIn('identity is not inherited', row.reason)
        self.assertIn('that instance identity is not inherited', ' | '.join(row.evidence))

    def test_same_instance_and_different_boot_are_distinguished(self):
        self.assertEqual(
            continuity_for(30, 300, {30: 300}, previous_boot_id=BOOT, current_boot_id=BOOT),
            Continuity.SAME,
        )
        self.assertEqual(
            continuity_for(30, 300, {30: 300}, previous_boot_id=BOOT, current_boot_id=OTHER_BOOT),
            Continuity.DIFFERENT_BOOT,
        )
        self.assertEqual(
            continuity_for(31, 300, {30: 300}, previous_boot_id=BOOT, current_boot_id=BOOT),
            Continuity.NEW,
        )

    def test_previous_instance_starts_ignores_unusable_rows(self):
        rows = (
            AgentInstance(30, 300, 'omp', OriginEvidence(), TerminalAttachment.NONE),
            AgentInstance(30, 400, 'omp', OriginEvidence(), TerminalAttachment.NONE),
            AgentInstance(True, 500, 'omp', OriginEvidence(), TerminalAttachment.NONE),
            AgentInstance(31, -1, 'omp', OriginEvidence(), TerminalAttachment.NONE),
        )
        self.assertEqual(previous_instance_starts(rows), {30: 300})

    def test_row_whose_identity_changes_between_passes_is_never_reported(self):
        terminal_session(self.tree)
        original = ownership._sample
        changed = {'done': False}

        def sample(proc, pid, uid):
            result = original(proc, pid, uid)
            if pid == 30 and not changed['done']:
                changed['done'] = True
                self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30,
                                  foreground=30, start=424242)
            return result

        with patch.object(ownership, '_sample', side_effect=sample):
            self.assertEqual(self.tree.rows(), ())


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_ssh_boundary_offers_no_local_reopen(self):
        self.tree.process(10, 1, 'sshd', '/usr/sbin/sshd')
        self.tree.process(20, 10, 'bash', '/usr/bin/bash', tty=1, session=20, group=20, foreground=30)
        self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30, foreground=30)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.SSH_BOUNDARY)
        self.assertEqual(row.reopen, ReopenOffer.NOT_OFFERED)
        self.assertIn('SSH boundary recorded in ancestry', ' | '.join(row.evidence))
        entry, = plan_reopen((row,))
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)

    def test_container_boundary_is_never_merged_with_a_same_named_local_process(self):
        terminal_session(self.tree)
        self.tree.process(40, 1, 'omp', '/usr/bin/omp', pid_ns=CONTAINER_NS, mnt_ns='mnt:[4026539999]')
        rows = {row.instance.pid: row for row in self.tree.rows()}
        self.assertEqual(rows[30].kind, OwnershipKind.STANDALONE_TERMINAL)
        self.assertEqual(rows[40].kind, OwnershipKind.CONTAINER_BOUNDARY)
        self.assertEqual(rows[40].boundary, Boundary.DIFFERENT)
        self.assertEqual(rows[40].reopen, ReopenOffer.NOT_OFFERED)
        self.assertNotEqual(rows[30].instance, rows[40].instance)
        self.assertEqual(rows[30].instance.pid_namespace, OBSERVER_NS)
        self.assertEqual(rows[40].instance.pid_namespace, CONTAINER_NS)
        plan = plan_reopen(tuple(rows.values()))
        self.assertEqual([entry.instance.pid for entry in plan], [30, 40])
        self.assertIs(plan[1].offer, ReopenOffer.NOT_OFFERED)
        self.assertIsNone(plan[1].reference)

    def test_boundary_row_refuses_even_a_verified_reference(self):
        self.tree.process(40, 1, 'omp', '/usr/bin/omp', pid_ns=CONTAINER_NS, mnt_ns='mnt:[4026539999]')
        row = self.tree.only()
        entry, = plan_reopen((row,), {row.instance: ProviderReference('session', 'abc')})
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)
        self.assertIsNone(entry.reference)

    def test_unknown_observer_namespace_is_partial_not_a_boundary_claim(self):
        terminal_session(self.tree)
        self.tree.set_observer_namespaces(None, None)
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNREADABLE_METADATA)
        self.assertEqual(row.boundary, Boundary.UNKNOWN)
        self.assertEqual(row.authority, Authority.PARTIAL)


class UnreadableMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_missing_executable_path_is_partial_with_a_reason(self):
        terminal_session(self.tree)
        (self.tree.root / '30' / 'exe').unlink()
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNREADABLE_METADATA)
        self.assertEqual(row.identity, IdentityBasis.UNREADABLE)
        self.assertIn('is not available', row.reason)

    def test_unreadable_executable_path_is_partial_with_a_reason(self):
        terminal_session(self.tree)
        real_readlink = os.readlink

        def readlink(path, *, dir_fd=None):
            if path == '30/exe':
                raise PermissionError(errno.EACCES, 'denied')
            return real_readlink(path, dir_fd=dir_fd)

        with patch.object(ownership.os, 'readlink', side_effect=readlink):
            row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNREADABLE_METADATA)
        self.assertIn('could not be read', row.reason)

    def test_unreadable_ancestor_executable_blocks_every_ownership_claim(self):
        terminal_session(self.tree)
        real_readlink = os.readlink

        def readlink(path, *, dir_fd=None):
            if path == '10/exe':
                raise PermissionError(errno.EACCES, 'denied')
            return real_readlink(path, dir_fd=dir_fd)

        with patch.object(ownership.os, 'readlink', side_effect=readlink):
            row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNREADABLE_METADATA)
        self.assertEqual(row.reopen, ReopenOffer.NOT_OFFERED)
        self.assertIn('no host, terminal, or multiplexer claim', row.reason)

    def test_unreadable_namespace_link_is_partial(self):
        terminal_session(self.tree)
        (self.tree.root / '30' / 'ns' / 'pid').unlink()
        row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.UNREADABLE_METADATA)
        self.assertEqual(row.boundary, Boundary.UNKNOWN)
        self.assertIn('namespace identity could not be established', row.reason)

    def test_unreadable_parent_metadata_is_reported_as_ancestry_loss(self):
        terminal_session(self.tree)
        real_open = os.open

        def open_process(path, *args, **kwargs):
            if path == '20':
                raise PermissionError(errno.EACCES, 'process directory denied')
            return real_open(path, *args, **kwargs)

        with patch('termrecall.processes.os.open', side_effect=open_process):
            row = self.tree.only()
        self.assertEqual(row.kind, OwnershipKind.REPARENTED)
        self.assertEqual(row.authority, Authority.PARTIAL)

    def test_missing_process_root_is_not_an_empty_inventory(self):
        with self.assertRaises(FileNotFoundError):
            collect_linux_facts(os.getuid(), self.tree.root / 'missing', boot_id=BOOT)


class ProviderReferenceTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_missing_provider_reference_offers_nothing(self):
        terminal_session(self.tree)
        row = self.tree.only()
        entry, = plan_reopen((row,))
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)
        self.assertIn('no provider-confirmed workspace, thread, or session ID', entry.reason)

    def test_unverified_reference_is_explained_and_never_replaced(self):
        terminal_session(self.tree)
        first = self.tree.only()
        other = ProcTree(self)
        terminal_session(other, agent_pid=41, foreground=41)
        second = other.only()
        plan = plan_reopen(
            (first, second),
            {first.instance: ProviderReference('session', 'verified-one')},
            unverified={second.instance: ProviderReference('session', 'moved-one')},
        )
        offers = {entry.instance.pid: entry for entry in plan}
        self.assertIs(offers[30].offer, ReopenOffer.PROVIDER_REFERENCE_REQUIRED)
        self.assertEqual(offers[30].reference, ProviderReference('session', 'verified-one'))
        self.assertIs(offers[41].offer, ReopenOffer.NOT_OFFERED)
        self.assertIsNone(offers[41].reference)
        self.assertIn('moved-one could not be verified', offers[41].reason)
        self.assertIn('no fallback to a different conversation', offers[41].reason)

    def test_incompatible_reference_kind_is_refused(self):
        self.tree.process(10, 1, 't3code', '/opt/T3 Code/t3code')
        self.tree.process(20, 10, 'node', '/usr/bin/node', tty=1, session=20, group=20, foreground=30)
        self.tree.process(30, 20, 'omp', '/usr/bin/omp', tty=1, session=20, group=30, foreground=30)
        row = self.tree.only()
        entry, = plan_reopen((row,), {row.instance: ProviderReference('session', 'abc')})
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)
        self.assertIn('cannot reopen this', entry.reason)

    def test_provider_reference_validation(self):
        for kind, identifier in (('argv', 'x'), ('session', ''), ('session', 'a\nb'), ('session', 'x' * 257)):
            with self.subTest(kind=kind, identifier=identifier):
                with self.assertRaises(ValueError):
                    ProviderReference(kind, identifier)


class RepeatedRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)

    def test_repeated_observation_never_duplicates_an_instance(self):
        terminal_session(self.tree)
        rows = self.tree.rows()
        self.assertEqual(self.tree.rows(), rows)
        reference = ProviderReference('session', 'abc')
        plan = plan_reopen(rows, {rows[0].instance: reference})
        self.assertEqual(plan_reopen(rows, {rows[0].instance: reference}), plan)
        self.assertEqual(plan_reopen(rows + rows, {rows[0].instance: reference}), plan)
        self.assertEqual(len(plan), 1)

    def test_conflicting_observations_for_one_instance_offer_nothing(self):
        terminal_session(self.tree)
        rows = self.tree.rows()
        conflicting = ownership.Ownership(
            rows[0].instance, rows[0].name, OwnershipKind.HEADLESS_WORKER, Authority.PARTIAL,
            rows[0].identity, rows[0].boundary, ReopenOffer.NOT_OFFERED, 'different facts', (),
        )
        entry, = plan_reopen((rows[0], conflicting))
        self.assertIs(entry.offer, ReopenOffer.NOT_OFFERED)
        self.assertIn('conflicting observations', entry.reason)

    def test_plan_is_a_pure_function_of_its_inputs(self):
        terminal_session(self.tree)
        rows = self.tree.rows()
        before = plan_reopen(rows)
        self.assertEqual(before, plan_reopen(rows))
        self.assertEqual(len({entry.instance for entry in before}), len(before))


class NoLaunchTests(unittest.TestCase):
    def test_module_cannot_launch_anything(self):
        source = Path(ownership.__file__).read_text(encoding='utf-8')
        for forbidden in ('subprocess', 'Popen', 'os.exec', 'os.system', 'os.spawn', 'forkpty', 'os.fork'):
            self.assertNotIn(forbidden, source)

    def test_ownership_records_carry_no_command(self):
        fields = set(ownership.Ownership.__dataclass_fields__)
        self.assertEqual(fields, {
            'instance', 'name', 'kind', 'authority', 'identity', 'boundary', 'reopen', 'reason', 'evidence',
        })
        plan_fields = set(ownership.ReopenPlanEntry.__dataclass_fields__)
        self.assertEqual(plan_fields, {'instance', 'offer', 'reference', 'reason'})
        for offer in ReopenOffer:
            self.assertNotIn('launch', offer.value)

    def test_live_ownership_requires_linux(self):
        with patch.object(ownership.sys, 'platform', 'freebsd'):
            with self.assertRaises(NotImplementedError):
                live_ownership()


class RecordedObservationTests(unittest.TestCase):
    def test_recorded_rows_are_always_partial_and_offer_nothing(self):
        rows = (
            AgentInstance(30, 300, 'omp', OriginEvidence('T3 Code', 'kitty', True), TerminalAttachment.FOREGROUND),
            AgentInstance(31, 310, 'omp', OriginEvidence(None, 'kitty', True), TerminalAttachment.NONE),
            AgentInstance(32, 320, 'omp', OriginEvidence(), TerminalAttachment.OTHER),
        )
        kinds = []
        for row in rows:
            result = classify_recorded(row, recorded_boot_id=BOOT, current_boot_id=BOOT)
            self.assertEqual(result.authority, Authority.PARTIAL)
            self.assertEqual(result.reopen, ReopenOffer.NOT_OFFERED)
            self.assertEqual(result.boundary, Boundary.UNKNOWN)
            self.assertIn('were not recorded in this observation', ' | '.join(result.evidence))
            kinds.append(result.kind)
        self.assertEqual(kinds, [
            OwnershipKind.HOSTED_PTY, OwnershipKind.HEADLESS_WORKER, OwnershipKind.UNVERIFIED_RECORDING,
        ])

    def test_recording_from_another_boot_cannot_establish_ownership(self):
        row = AgentInstance(30, 300, 'omp', OriginEvidence('T3 Code', None, True), TerminalAttachment.FOREGROUND)
        result = classify_recorded(row, recorded_boot_id=BOOT, current_boot_id=OTHER_BOOT)
        self.assertEqual(result.kind, OwnershipKind.UNVERIFIED_RECORDING)
        self.assertIn('different boot', result.reason)

    def test_unreadable_current_boot_is_explained(self):
        row = AgentInstance(30, 300, 'omp', OriginEvidence(), TerminalAttachment.NONE)
        result = classify_recorded(row, recorded_boot_id=BOOT, current_boot_id=None)
        self.assertEqual(result.kind, OwnershipKind.UNVERIFIED_RECORDING)
        self.assertIn('current boot identity could not be read', result.reason)


class CliOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tree = ProcTree(self)
        terminal_session(self.tree)

    def test_live_agents_shows_ownership_without_scanning_twice_for_instances(self):
        stdout, stderr = StringIO(), StringIO()
        with patch('termrecall.agent_inventory.live_agent_instances', return_value=()) as inventory, patch(
            'termrecall.ownership.collect_linux_facts', return_value=self.tree.facts(),
        ), patch('termrecall.paths.read_boot_id', return_value=BOOT):
            self.assertEqual(run(['agents'], StringIO(), stdout, stderr), 0)
        inventory.assert_called_once_with()
        output = stdout.getvalue()
        self.assertIn('Live coding-agent process names: 0 (not resumable sessions)', output)
        self.assertIn('Ownership classification from an independent read-only scan', output)
        self.assertIn('standalone terminal job', output)
        self.assertEqual(stderr.getvalue(), '')

    def test_saved_observation_shows_partial_ownership_without_scanning(self):
        directory = tempfile.TemporaryDirectory(dir=_SCRATCH)
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'agents-last.json'
        snapshot_row = AgentInstance(30, 300, 'omp', OriginEvidence('T3 Code', None, True),
                                     TerminalAttachment.FOREGROUND)
        stdout, stderr = StringIO(), StringIO()
        with patch('termrecall.agent_snapshot.observation_path', return_value=path), patch(
            'termrecall.agent_snapshot.live_agent_instances', return_value=(snapshot_row,),
        ), patch('termrecall.agent_snapshot.read_boot_id', return_value=BOOT), patch(
            'termrecall.paths.read_boot_id', return_value=BOOT,
        ):
            self.assertEqual(run(['agents', '--save'], StringIO(), stdout, stderr), 0)
        output = stdout.getvalue()
        self.assertIn('Ownership of the recorded observation (not live; never authorizes a launch)', output)
        self.assertIn('host-provided PTY', output)
        self.assertIn('partial', output)
        self.assertEqual(stderr.getvalue(), '')

    def test_unavailable_ownership_scan_is_reported_without_failing_the_command(self):
        stdout, stderr = StringIO(), StringIO()
        with patch('termrecall.agent_inventory.live_agent_instances', return_value=()), patch(
            'termrecall.ownership.live_ownership', side_effect=OSError('scan failed'),
        ):
            self.assertEqual(run(['agents'], StringIO(), stdout, stderr), 0)
        self.assertIn('Ownership classification unavailable: scan failed', stdout.getvalue())
        self.assertEqual(stderr.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
