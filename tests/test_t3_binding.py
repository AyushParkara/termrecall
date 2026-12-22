# SPDX-License-Identifier: GPL-3.0-or-later
"""Evidence-rule tests for T3 thread binding.

Every fixture is synthetic: a temporary proc tree, a temporary T3 state
directory with its own SQLite file, and stub seams. Nothing here reads the
real ``~/.t3`` state or any real user data.
"""

from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.agent_snapshot import AgentSnapshot
from termrecall.t3_binding import (
    BindingStateError, EvidenceUnavailable, InstanceKey, Liveness, ProcessEvidence, RefusalReason,
    RejectedObservation, SqliteT3State, StateUnavailable, T3Binding, T3Refusal, T3StateReader,
    ThreadState, bind_observation, binding_path, default_evidence_reader, evaluate_instance,
    linux_process_evidence, load_binding_state, release_thread_binding,
)
from termrecall.t3_reference import T3ThreadReference

BOOT = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
OTHER_BOOT = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
ENVIRONMENT = "env-01"
THREAD_A = "thread-a"
THREAD_B = "thread-b"
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def _stat_line(pid: int, comm: str, ppid: int, start: int) -> bytes:
    """A /proc/<pid>/stat line the shared parser accepts."""
    suffix = [b"S", str(ppid).encode(), b"0", b"0", b"0", b"0"] + [b"0"] * 13
    suffix += [str(start).encode()] + [b"0"] * 30
    return f"{pid} ({comm}) ".encode() + b" ".join(suffix) + b"\n"


class FakeState(T3StateReader):
    """A T3 state seam with no database behind it."""

    def __init__(self, *, environment=ENVIRONMENT, threads=None, environment_error=None, thread_error=None):
        self.environment = environment
        self.threads = dict(threads or {})
        self.environment_error = environment_error
        self.thread_error = thread_error
        self.thread_queries = []

    def environment_id(self) -> str:
        if self.environment_error is not None:
            raise self.environment_error
        return self.environment

    def thread_state(self, thread_id: str) -> ThreadState:
        self.thread_queries.append(thread_id)
        if self.thread_error is not None:
            raise self.thread_error
        return self.threads.get(thread_id, ThreadState.UNKNOWN)


class StubEvidence:
    """A process-evidence seam driven by a pid mapping."""

    def __init__(self, mapping=None):
        self.mapping = dict(mapping or {})
        self.calls = []

    def __call__(self, pid: int) -> ProcessEvidence:
        self.calls.append(pid)
        item = self.mapping.get(pid)
        if item is None:
            raise EvidenceUnavailable(RefusalReason.PROCESS_GONE, f"no process directory for pid {pid}")
        if isinstance(item, BaseException):
            raise item
        return item


def evidence(start_time: int, thread_id: str | None, inherited_from: int | None = None) -> ProcessEvidence:
    return ProcessEvidence(start_time, thread_id, inherited_from)


def row(pid: int, start_time: int, tool: str = "pi") -> AgentInstance:
    return AgentInstance(pid, start_time, tool, OriginEvidence(), TerminalAttachment.NONE)


def snapshot(rows, boot: str = BOOT) -> AgentSnapshot:
    return AgentSnapshot(boot, NOW, tuple(rows))


class BindingFixture(unittest.TestCase):
    """Temporary private state, a synthetic proc tree and a synthetic T3 state."""

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(os.path.realpath(directory.name))
        self.state_dir = self.root / "state"
        self.path = self.state_dir / "t3-bindings.json"
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.t3 = self.root / "t3"
        self.t3.mkdir()

    def write_process(self, pid, *, comm="pi", ppid=1, start=1000, thread_id=None, environ=None):
        entry = self.proc / str(pid)
        entry.mkdir(exist_ok=True)
        (entry / "stat").write_bytes(_stat_line(pid, comm, ppid, start))
        if environ is None:
            entries = [b"PATH=/usr/bin", b"HOME=/home/synthetic"]
            if thread_id is not None:
                entries.append(b"T3CODE_THREAD_ID=" + thread_id.encode())
            environ = b"\0".join(entries) + b"\0"
        (entry / "environ").write_bytes(environ)
        return entry

    def write_state_db(self, rows=(), *, table=True):
        database = self.t3 / "statev2.sqlite"
        connection = sqlite3.connect(database)
        try:
            if table:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS orchestration_v2_projection_threads ("
                    "thread_id TEXT PRIMARY KEY, archived_at TEXT, deleted_at TEXT)"
                )
                connection.executemany(
                    "INSERT OR REPLACE INTO orchestration_v2_projection_threads "
                    "(thread_id, archived_at, deleted_at) VALUES (?, ?, ?)", rows,
                )
            else:
                connection.execute("CREATE TABLE unrelated (x TEXT)")
            connection.commit()
        finally:
            connection.close()
        return database

    def write_environment_id(self, value=ENVIRONMENT):
        (self.t3 / "environment-id").write_text(value, encoding="ascii")

    def write_bindings_file(self, payload, *, mode=0o600):
        self.state_dir.mkdir(exist_ok=True)
        self.path.write_text(json.dumps(payload), encoding="ascii")
        os.chmod(self.path, mode)

    def stored(self):
        return load_binding_state(self.path)

    def reasons(self, result):
        return [decision.reason for decision in result.decisions if isinstance(decision, T3Refusal)]


class PositiveBindingTests(BindingFixture):
    def test_binds_only_when_every_evidence_step_holds(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)]),
            path=self.path, evidence_reader=reader, state_reader=state,
            current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(len(result.decisions), 1)
        decision = result.decisions[0]
        self.assertIsInstance(decision, T3Binding)
        self.assertEqual(decision.instance, InstanceKey(BOOT, 4242, 987654))
        self.assertEqual(decision.reference, T3ThreadReference(ENVIRONMENT, THREAD_A))
        self.assertEqual(decision.bound_at, NOW)
        self.assertTrue(result.persisted)
        self.assertFalse(result.dry_run)
        self.assertIsNone(result.error)
        self.assertEqual(result.bindings, (decision,))
        self.assertEqual(result.refusals, ())
        self.assertEqual(self.stored().bindings, (decision,))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        # The process was re-read, so identity was verified live.
        self.assertEqual(reader.calls, [4242])

    def test_binding_is_data_only_and_never_launches_anything(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})
        with patch("webbrowser.open", side_effect=AssertionError("no browser")), patch(
            "subprocess.Popen", side_effect=AssertionError("no launch"),
        ), patch("subprocess.run", side_effect=AssertionError("no launch")):
            result = bind_observation(
                snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                state_reader=state, current_boot_id=BOOT, now=NOW,
            )
        self.assertEqual(len(result.bindings), 1)
        source = Path(sys.modules["termrecall.t3_binding"].__file__).read_text(encoding="utf-8")
        self.assertNotIn("webbrowser", source)
        self.assertNotIn("subprocess", source)

    def test_dry_run_decides_without_writing(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW, dry_run=True,
        )

        self.assertIsInstance(result.decisions[0], T3Binding)
        self.assertFalse(result.persisted)
        self.assertTrue(result.dry_run)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.state_dir.exists())


class RefusalTests(BindingFixture):
    def test_thread_in_state_without_process_link_is_refused(self):
        reader = StubEvidence({4242: evidence(987654, None)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.NO_AUTHORITATIVE_THREAD_LINK])
        self.assertEqual(result.bindings, ())
        self.assertEqual(len(result.refusals), 1)
        self.assertEqual(result.refusals[0].instance, InstanceKey(BOOT, 4242, 987654))
        self.assertEqual(self.stored().bindings, ())

    def test_ended_and_unknown_threads_are_refused(self):
        cases = (
            ({THREAD_A: ThreadState.ENDED}, RefusalReason.THREAD_ENDED),
            ({}, RefusalReason.THREAD_NOT_IN_PROVIDER_STATE),
        )
        for threads, expected in cases:
            with self.subTest(expected=expected):
                reader = StubEvidence({4242: evidence(987654, THREAD_A)})
                state = FakeState(threads=threads)
                result = bind_observation(
                    snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                    state_reader=state, current_boot_id=BOOT, now=NOW,
                )
                self.assertEqual(self.reasons(result), [expected])
                self.assertEqual(result.bindings, ())

    def test_process_identity_and_liveness_are_reverified(self):
        cases = (
            (StubEvidence({4242: evidence(111111, THREAD_A)}), RefusalReason.PROCESS_IDENTITY_CHANGED),
            (StubEvidence({}), RefusalReason.PROCESS_GONE),
            (
                StubEvidence({4242: EvidenceUnavailable(
                    RefusalReason.PROCESS_EVIDENCE_UNREADABLE, "permission denied")}),
                RefusalReason.PROCESS_EVIDENCE_UNREADABLE,
            ),
        )
        for reader, expected in cases:
            with self.subTest(expected=expected):
                state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})
                result = bind_observation(
                    snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                    state_reader=state, current_boot_id=BOOT, now=NOW,
                )
                self.assertEqual(self.reasons(result), [expected])
                self.assertEqual(result.bindings, ())

    def test_observation_from_another_boot_is_refused_without_reading_evidence(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)], boot=OTHER_BOOT), path=self.path,
            evidence_reader=reader, state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.OBSERVATION_NOT_CURRENT_BOOT])
        self.assertEqual(reader.calls, [])
        self.assertEqual(result.bindings, ())

    def test_inherited_thread_id_is_refused(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A, inherited_from=4200)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.INHERITED_THREAD_LINK])
        self.assertEqual(result.bindings, ())

    def test_unreadable_provider_state_refuses_without_crashing(self):
        cases = (
            (
                FakeState(environment_error=StateUnavailable(
                    RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, "environment-id is absent")),
                RefusalReason.ENVIRONMENT_ID_UNAVAILABLE,
            ),
            (
                FakeState(threads={THREAD_A: ThreadState.ACTIVE}, thread_error=StateUnavailable(
                    RefusalReason.STATE_UNREADABLE, "statev2.sqlite is absent")),
                RefusalReason.STATE_UNREADABLE,
            ),
        )
        for state, expected in cases:
            with self.subTest(expected=expected):
                reader = StubEvidence({4242: evidence(987654, THREAD_A)})
                result = bind_observation(
                    snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                    state_reader=state, current_boot_id=BOOT, now=NOW,
                )
                self.assertEqual(self.reasons(result), [expected])
                self.assertEqual(result.bindings, ())

    def test_a_failing_seam_refuses_instead_of_raising(self):
        class Broken:
            def __call__(self, pid):
                raise RuntimeError("reader exploded")

        class BrokenState(T3StateReader):
            def environment_id(self):
                raise RuntimeError("state exploded")

            def thread_state(self, thread_id):
                raise RuntimeError("state exploded")

        reader = Broken()
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.PROCESS_EVIDENCE_UNREADABLE])

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=BrokenState(), current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.STATE_UNREADABLE])

    def test_missing_boot_id_refuses_every_instance(self):
        with patch("termrecall.paths.read_boot_id", side_effect=OSError("no boot id")):
            result = bind_observation(
                snapshot([row(4242, 987654)]), path=self.path,
                evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
                state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}), now=NOW,
            )
        self.assertEqual(self.reasons(result), [RefusalReason.BOOT_ID_UNAVAILABLE])
        self.assertFalse(result.persisted)
        self.assertIn("boot-id-unavailable", result.error)


class MalformedIdentifierTests(BindingFixture):
    def test_unusable_thread_ids_are_rejected(self):
        for thread_id in ("thread/a", "..", ".", "x" * 257, "thread a", "thread\nb"):
            with self.subTest(thread_id=thread_id):
                reader = StubEvidence({4242: evidence(987654, thread_id)})
                state = FakeState(threads={thread_id: ThreadState.ACTIVE})
                result = bind_observation(
                    snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                    state_reader=state, current_boot_id=BOOT, now=NOW,
                )
                self.assertEqual(self.reasons(result), [RefusalReason.MALFORMED_THREAD_ID])
                self.assertEqual(result.bindings, ())

    def test_unusable_environment_id_is_rejected(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        for environment in ("..", ".", "env/01", "x" * 257, "env 01"):
            with self.subTest(environment=environment):
                state = FakeState(environment=environment, threads={THREAD_A: ThreadState.ACTIVE})
                result = bind_observation(
                    snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
                    state_reader=state, current_boot_id=BOOT, now=NOW,
                )
                self.assertEqual(self.reasons(result), [RefusalReason.MALFORMED_THREAD_ID])
                self.assertEqual(result.bindings, ())

    def test_a_provider_thread_id_the_product_cannot_represent_is_refused_with_evidence(self):
        """Known limitation, kept visible rather than silently worked around.

        T3 records thread ids containing ':' and '%'. The product's own
        T3ThreadReference rejects them, and this lane must not change what the
        existing thread commands accept, so the instance is refused with a
        diagnostic that shows provider state was consulted.
        """
        thread_id = "t3code:run-1:abc%0123456789abcdef0123456789abcdef%aaaaaaaa-bbbb"
        reader = StubEvidence({4242: evidence(987654, thread_id)})
        state = FakeState(threads={thread_id: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        refusal = result.decisions[0]
        self.assertIsInstance(refusal, T3Refusal)
        self.assertIs(refusal.reason, RefusalReason.MALFORMED_THREAD_ID)
        self.assertIn("thread id cannot form an exact T3 thread reference", refusal.detail)
        self.assertIn("T3 state records this thread as active", refusal.detail)
        self.assertEqual(result.bindings, ())
        self.assertEqual(state.thread_queries, [thread_id])

    def test_non_text_thread_id_is_rejected(self):
        reader = StubEvidence({4242: evidence(987654, 12345)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.MALFORMED_THREAD_ID])

    def test_malformed_observation_rows_are_rejected_without_crashing(self):
        reader = StubEvidence({4242: evidence(987654, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})
        rows = [
            row(4242, 987654),
            AgentInstance(0, 987654, "pi", OriginEvidence(), TerminalAttachment.NONE),
            AgentInstance(4243, -1, "pi", OriginEvidence(), TerminalAttachment.NONE),
            AgentInstance(4244, 987654, "not a name!", OriginEvidence(), TerminalAttachment.NONE),
        ]

        result = bind_observation(
            snapshot(rows), path=self.path, evidence_reader=reader, state_reader=state,
            current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(len(result.rejected), 3)
        self.assertEqual([item.index for item in result.rejected], [1, 2, 3])
        self.assertTrue(all(isinstance(item, RejectedObservation) for item in result.rejected))
        self.assertTrue(all(item.reason is RefusalReason.MALFORMED_OBSERVATION for item in result.rejected))
        self.assertEqual(len(result.decisions), 1)
        self.assertIsInstance(result.decisions[0], T3Binding)
        self.assertEqual(len(result.bindings), 1)

    def test_malformed_observation_boot_id_rejects_every_row(self):
        result = bind_observation(
            snapshot([row(4242, 987654)], boot="not-a-uuid"), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(len(result.rejected), 1)
        self.assertEqual(result.decisions, ())
        self.assertEqual(result.bindings, ())


class CrossBindingTests(BindingFixture):
    """Two look-alike agents must never borrow each other's thread."""

    def test_two_agents_in_one_directory_keep_their_own_threads(self):
        reader = StubEvidence({
            100: evidence(1000, THREAD_A),
            200: evidence(2000, THREAD_B),
        })
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE})
        # Same process name, same origin label: nothing but process evidence
        # distinguishes them, and the observation carries no directory at all.
        rows = [row(100, 1000, "pi"), row(200, 2000, "pi")]

        result = bind_observation(
            snapshot(rows), path=self.path, evidence_reader=reader, state_reader=state,
            current_boot_id=BOOT, now=NOW,
        )

        bound = {binding.instance.pid: binding.reference.thread_id for binding in result.bindings}
        self.assertEqual(bound, {100: THREAD_A, 200: THREAD_B})

    def test_a_look_alike_without_its_own_link_is_never_given_the_other_thread(self):
        reader = StubEvidence({100: evidence(1000, THREAD_A), 200: evidence(2000, None)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(100, 1000, "pi"), row(200, 2000, "pi")]), path=self.path,
            evidence_reader=reader, state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(len(result.bindings), 1)
        self.assertEqual(result.bindings[0].instance.pid, 100)
        self.assertEqual(result.bindings[0].reference.thread_id, THREAD_A)
        self.assertEqual(self.reasons(result), [RefusalReason.NO_AUTHORITATIVE_THREAD_LINK])

    def test_recency_never_picks_a_thread(self):
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE})
        # The newer process carries thread A, the older one thread B.
        reader = StubEvidence({100: evidence(1000, THREAD_B), 900: evidence(9000, THREAD_A)})

        result = bind_observation(
            snapshot([row(100, 1000, "pi"), row(900, 9000, "pi")]), path=self.path,
            evidence_reader=reader, state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        bound = {binding.instance.pid: binding.reference.thread_id for binding in result.bindings}
        self.assertEqual(bound, {100: THREAD_B, 900: THREAD_A})


class UniquenessTests(BindingFixture):
    def _bind_first(self, pid=100, start=1000, thread=THREAD_A, reader=None, boot=BOOT):
        reader = reader or StubEvidence({pid: evidence(start, thread)})
        state = FakeState(threads={thread: ThreadState.ACTIVE})
        return bind_observation(
            snapshot([row(pid, start)], boot=boot), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

    def test_repeated_collection_and_a_restart_never_duplicate(self):
        first = self._bind_first()
        later = NOW + timedelta(hours=3)
        reader = StubEvidence({100: evidence(1000, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        second = bind_observation(
            snapshot([row(100, 1000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=later,
        )

        self.assertEqual(len(second.bindings), 1)
        self.assertEqual(second.decisions[0], first.decisions[0])
        self.assertEqual(second.decisions[0].bound_at, NOW)  # unchanged, not re-stamped
        self.assertEqual(len(self.stored().bindings), 1)

        # A simulated restart: brand-new seams reading the same private file.
        restarted = bind_observation(
            snapshot([row(100, 1000)]), path=self.path,
            evidence_reader=StubEvidence({100: evidence(1000, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=later + timedelta(hours=1),
        )
        self.assertEqual(len(restarted.bindings), 1)
        self.assertEqual(restarted.decisions[0].bound_at, NOW)
        self.assertEqual(self.stored().bindings, (first.decisions[0],))

    def test_a_thread_is_never_bound_to_two_live_instances(self):
        self._bind_first()
        reader = StubEvidence({
            100: evidence(1000, THREAD_A),   # the live incumbent
            300: evidence(3000, THREAD_A),   # a second instance claiming it
        })
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(300, 3000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.THREAD_BOUND_TO_LIVE_INSTANCE])
        self.assertEqual(len(self.stored().bindings), 1)
        self.assertEqual(self.stored().bindings[0].instance.pid, 100)

    def test_an_incumbent_that_cannot_be_proven_dead_blocks_the_thread(self):
        self._bind_first()
        reader = StubEvidence({
            100: EvidenceUnavailable(RefusalReason.PROCESS_EVIDENCE_UNREADABLE, "permission denied"),
            300: evidence(3000, THREAD_A),
        })
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(300, 3000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.INCUMBENT_EVIDENCE_UNREADABLE])
        self.assertEqual(len(self.stored().bindings), 1)

    def test_a_provably_dead_incumbent_releases_the_thread(self):
        self._bind_first()
        # The incumbent process is gone; a new instance may take the thread.
        reader = StubEvidence({300: evidence(3000, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(300, 3000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertIsInstance(result.decisions[0], T3Binding)
        self.assertEqual(len(result.bindings), 1)
        self.assertEqual(result.bindings[0].instance.pid, 300)

    def test_an_incumbent_from_another_boot_is_dead(self):
        self._bind_first(boot=OTHER_BOOT)
        reader = StubEvidence({300: evidence(3000, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(300, 3000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )
        self.assertIsInstance(result.decisions[0], T3Binding)
        self.assertEqual(len(result.bindings), 1)

    def test_one_instance_keeps_one_reference(self):
        self._bind_first()
        reader = StubEvidence({100: evidence(1000, THREAD_B)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(100, 1000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.INSTANCE_ALREADY_BOUND])
        self.assertEqual(len(self.stored().bindings), 1)
        self.assertEqual(self.stored().bindings[0].reference.thread_id, THREAD_A)

    def test_two_instances_in_one_run_cannot_claim_one_thread(self):
        reader = StubEvidence({100: evidence(1000, THREAD_A), 200: evidence(2000, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(100, 1000), row(200, 2000)]), path=self.path,
            evidence_reader=reader, state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(len(result.bindings), 1)
        self.assertEqual(self.reasons(result), [RefusalReason.THREAD_BOUND_TO_LIVE_INSTANCE])


class PrivateStateTests(BindingFixture):
    def test_corrupt_bindings_file_refuses_and_is_never_overwritten(self):
        self.state_dir.mkdir()
        self.path.write_bytes(b"{not json at all")
        os.chmod(self.path, 0o600)
        before = self.path.read_bytes()

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])
        self.assertFalse(result.persisted)
        self.assertEqual(self.path.read_bytes(), before)

    def test_unknown_version_is_refused_and_kept(self):
        self.write_bindings_file({"version": 2, "bindings": [], "refusals": []})
        before = self.path.read_bytes()

        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])
        self.assertEqual(self.path.read_bytes(), before)

    def test_non_private_and_non_regular_files_are_refused(self):
        self.state_dir.mkdir()
        self.path.write_text("{}", encoding="ascii")
        os.chmod(self.path, 0o644)
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])

        os.chmod(self.path, 0o600)
        self.path.unlink()
        os.symlink("/etc/hostname", self.path)
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])

    def test_oversized_file_is_refused(self):
        self.state_dir.mkdir()
        self.path.write_bytes(b"{" + b"x" * 300_000 + b"}")
        os.chmod(self.path, 0o600)
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])

    def test_a_locked_bindings_file_refuses_without_hanging(self):
        self.state_dir.mkdir()
        fd = os.open(self.state_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            result = bind_observation(
                snapshot([row(4242, 987654)]), path=self.path,
                evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
                state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
                current_boot_id=BOOT, now=NOW,
            )
        finally:
            os.close(fd)

        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_LOCKED])
        self.assertFalse(result.persisted)
        self.assertFalse(self.path.exists())

    def test_unsafe_state_directory_refuses(self):
        unsafe = self.root / "shared"
        unsafe.mkdir(mode=0o777)
        os.chmod(unsafe, 0o777)
        result = bind_observation(
            snapshot([row(4242, 987654)]), path=unsafe / "t3-bindings.json",
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_STATE_UNREADABLE])
        self.assertFalse(result.persisted)

    def test_ended_thread_prunes_the_stored_binding(self):
        self._bind_and_store()
        state = FakeState(threads={THREAD_A: ThreadState.ENDED})
        result = bind_observation(
            snapshot([]), path=self.path, evidence_reader=StubEvidence(),
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(len(result.pruned), 1)
        self.assertEqual(self.stored().bindings, ())

    def test_unreadable_provider_state_keeps_every_stored_binding(self):
        self._bind_and_store()
        state = FakeState(thread_error=StateUnavailable(RefusalReason.STATE_UNREADABLE, "absent"))
        result = bind_observation(
            snapshot([]), path=self.path, evidence_reader=StubEvidence(),
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )
        self.assertEqual(result.pruned, ())
        self.assertEqual(len(self.stored().bindings), 1)

    def _bind_and_store(self):
        bind_observation(
            snapshot([row(4242, 987654)]), path=self.path,
            evidence_reader=StubEvidence({4242: evidence(987654, THREAD_A)}),
            state_reader=FakeState(threads={THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )

    def test_the_cap_refuses_instead_of_raising(self):
        payload = {
            "version": 1,
            "bindings": [{
                "boot_id": BOOT, "pid": 1000 + index, "start_time": 5000 + index, "tool": "pi",
                "environment_id": ENVIRONMENT, "thread_id": f"thread-{index}",
                "bound_at": NOW.isoformat(),
            } for index in range(256)],
            "refusals": [],
        }
        self.write_bindings_file(payload)
        mapping = {1000 + index: evidence(5000 + index, f"thread-{index}") for index in range(256)}
        mapping[9999] = evidence(1, "thread-new")
        state = FakeState(threads={f"thread-{index}": ThreadState.ACTIVE for index in range(256)}
                          | {"thread-new": ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(9999, 1)]), path=self.path, evidence_reader=StubEvidence(mapping),
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(self.reasons(result), [RefusalReason.BINDING_LIMIT_REACHED])
        self.assertEqual(len(self.stored().bindings), 256)

    def test_dead_instances_are_reclaimed_before_the_cap_refuses(self):
        payload = {
            "version": 1,
            "bindings": [{
                "boot_id": BOOT, "pid": 1000 + index, "start_time": 5000 + index, "tool": "pi",
                "environment_id": ENVIRONMENT, "thread_id": f"thread-{index}",
                "bound_at": NOW.isoformat(),
            } for index in range(256)],
            "refusals": [],
        }
        self.write_bindings_file(payload)
        # Every stored instance is provably gone, so room is reclaimed.
        state = FakeState(threads={"thread-new": ThreadState.ACTIVE})

        result = bind_observation(
            snapshot([row(9999, 1)]), path=self.path,
            evidence_reader=StubEvidence({9999: evidence(1, "thread-new")}),
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )

        self.assertIsInstance(result.decisions[0], T3Binding)
        self.assertEqual(len(result.pruned), 256)
        self.assertEqual(len(self.stored().bindings), 1)


class ReleaseTests(BindingFixture):
    def _bind_two(self):
        reader = StubEvidence({100: evidence(1000, THREAD_A), 200: evidence(2000, THREAD_B)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE})
        return bind_observation(
            snapshot([row(100, 1000), row(200, 2000)]), path=self.path,
            evidence_reader=reader, state_reader=state, current_boot_id=BOOT, now=NOW,
        )

    def test_release_removes_only_the_exact_reference(self):
        self._bind_two()
        released = release_thread_binding(self.path, T3ThreadReference(ENVIRONMENT, THREAD_A))
        self.assertEqual([binding.instance.pid for binding in released], [100])
        remaining = self.stored().bindings
        self.assertEqual([binding.reference.thread_id for binding in remaining], [THREAD_B])

    def test_release_of_an_unknown_reference_changes_nothing(self):
        self._bind_two()
        before = self.path.read_bytes()
        self.assertEqual(release_thread_binding(self.path, T3ThreadReference(ENVIRONMENT, "thread-z")), ())
        self.assertEqual(self.path.read_bytes(), before)

    def test_release_dry_run_reports_without_writing(self):
        self._bind_two()
        before = self.path.read_bytes()
        released = release_thread_binding(
            self.path, T3ThreadReference(ENVIRONMENT, THREAD_A), dry_run=True)
        self.assertEqual(len(released), 1)
        self.assertEqual(self.path.read_bytes(), before)

    def test_release_requires_an_exact_reference(self):
        self._bind_two()
        with self.assertRaises(ValueError):
            release_thread_binding(self.path, "https://app.t3.codes/threads/env-01/thread-a")

    def test_release_of_an_absent_state_is_empty(self):
        self.assertEqual(release_thread_binding(self.path, T3ThreadReference(ENVIRONMENT, THREAD_A)), ())

    def test_releasing_lets_another_instance_take_the_thread(self):
        self._bind_two()
        release_thread_binding(self.path, T3ThreadReference(ENVIRONMENT, THREAD_A))
        reader = StubEvidence({300: evidence(3000, THREAD_A)})
        state = FakeState(threads={THREAD_A: ThreadState.ACTIVE})
        result = bind_observation(
            snapshot([row(300, 3000)]), path=self.path, evidence_reader=reader,
            state_reader=state, current_boot_id=BOOT, now=NOW,
        )
        self.assertIsInstance(result.decisions[0], T3Binding)


class LinuxEvidenceReaderTests(BindingFixture):
    """The real reader against a synthetic proc tree."""

    def test_reads_start_time_thread_id_and_inheritance(self):
        self.write_process(100, ppid=1, start=1000, thread_id=THREAD_A)
        self.write_process(200, ppid=100, start=2000, thread_id=THREAD_A)
        self.write_process(300, ppid=100, start=3000, thread_id=THREAD_B)
        self.write_process(400, ppid=1, start=4000)

        root = linux_process_evidence(100, self.proc)
        self.assertEqual((root.start_time, root.thread_id, root.inherited_from), (1000, THREAD_A, None))

        child = linux_process_evidence(200, self.proc)
        self.assertEqual((child.start_time, child.thread_id, child.inherited_from), (2000, THREAD_A, 100))

        sibling = linux_process_evidence(300, self.proc)
        self.assertEqual(sibling.inherited_from, None)

        plain = linux_process_evidence(400, self.proc)
        self.assertEqual((plain.thread_id, plain.inherited_from), (None, None))

    def test_inheritance_is_found_further_up_the_chain(self):
        self.write_process(100, ppid=1, start=1000, thread_id=THREAD_A)
        self.write_process(200, ppid=100, start=2000)
        self.write_process(300, ppid=200, start=3000, thread_id=THREAD_A)
        self.assertEqual(linux_process_evidence(300, self.proc).inherited_from, 100)

    def test_pid_reuse_breaks_the_chain_instead_of_proving_inheritance(self):
        # The parent started after the child, so it cannot be its ancestor.
        self.write_process(100, ppid=1, start=9000, thread_id=THREAD_A)
        self.write_process(200, ppid=100, start=2000, thread_id=THREAD_A)
        self.assertIsNone(linux_process_evidence(200, self.proc).inherited_from)

    def test_absent_and_unreadable_processes_refuse(self):
        with self.assertRaises(EvidenceUnavailable) as caught:
            linux_process_evidence(999, self.proc)
        self.assertIs(caught.exception.reason, RefusalReason.PROCESS_GONE)

        entry = self.proc / "500"
        entry.mkdir()
        (entry / "stat").write_bytes(_stat_line(500, "pi", 1, 5000))
        with self.assertRaises(EvidenceUnavailable) as caught:
            linux_process_evidence(500, self.proc)
        self.assertIs(caught.exception.reason, RefusalReason.PROCESS_EVIDENCE_UNREADABLE)

    def test_conflicting_and_non_ascii_thread_ids_refuse(self):
        self.write_process(
            100, start=1000,
            environ=b"T3CODE_THREAD_ID=thread-a\0T3CODE_THREAD_ID=thread-b\0",
        )
        with self.assertRaises(EvidenceUnavailable) as caught:
            linux_process_evidence(100, self.proc)
        self.assertIs(caught.exception.reason, RefusalReason.AMBIGUOUS_THREAD_LINK)

        self.write_process(200, start=2000, environ=b"T3CODE_THREAD_ID=thread-\xff\0")
        with self.assertRaises(EvidenceUnavailable) as caught:
            linux_process_evidence(200, self.proc)
        self.assertIs(caught.exception.reason, RefusalReason.MALFORMED_THREAD_ID)

    def test_oversized_environment_refuses(self):
        self.write_process(100, start=1000, environ=b"T3CODE_THREAD_ID=thread-a\0" + b"X" * (4 * 1024 * 1024 + 8))
        with self.assertRaises(EvidenceUnavailable) as caught:
            linux_process_evidence(100, self.proc)
        self.assertIs(caught.exception.reason, RefusalReason.PROCESS_EVIDENCE_UNREADABLE)

    @unittest.skipUnless(sys.platform == "linux", "Linux process evidence")
    def test_default_reader_is_the_linux_reader(self):
        self.assertIs(default_evidence_reader(), linux_process_evidence)


class SqliteStateReaderTests(BindingFixture):
    """The real state reader against a synthetic T3 database."""

    def test_active_ended_and_unknown_threads(self):
        self.write_environment_id()
        self.write_state_db([
            (THREAD_A, None, None),
            (THREAD_B, "2026-12-01T00:00:00Z", None),
            ("thread-c", None, "2026-12-01T00:00:00Z"),
        ])
        state = SqliteT3State(self.t3)
        self.assertEqual(state.environment_id(), ENVIRONMENT)
        self.assertIs(state.thread_state(THREAD_A), ThreadState.ACTIVE)
        self.assertIs(state.thread_state(THREAD_B), ThreadState.ENDED)
        self.assertIs(state.thread_state("thread-c"), ThreadState.ENDED)
        self.assertIs(state.thread_state("thread-missing"), ThreadState.UNKNOWN)

    def test_absent_database_and_table_refuse(self):
        self.write_environment_id()
        state = SqliteT3State(self.t3)
        with self.assertRaises(StateUnavailable) as caught:
            state.thread_state(THREAD_A)
        self.assertIs(caught.exception.reason, RefusalReason.STATE_UNREADABLE)

        self.write_state_db(table=False)
        with self.assertRaises(StateUnavailable) as caught:
            state.thread_state(THREAD_A)
        self.assertIs(caught.exception.reason, RefusalReason.STATE_UNREADABLE)

    def test_corrupt_database_refuses(self):
        self.write_environment_id()
        (self.t3 / "statev2.sqlite").write_bytes(b"this is not a database" * 64)
        with self.assertRaises(StateUnavailable) as caught:
            SqliteT3State(self.t3).thread_state(THREAD_A)
        self.assertIs(caught.exception.reason, RefusalReason.STATE_UNREADABLE)

    def test_locked_database_refuses(self):
        self.write_environment_id()
        database = self.write_state_db([(THREAD_A, None, None)])
        holder = sqlite3.connect(database, isolation_level=None)
        try:
            holder.execute("BEGIN EXCLUSIVE")
            with self.assertRaises(StateUnavailable) as caught:
                SqliteT3State(self.t3, timeout=0.05).thread_state(THREAD_A)
            self.assertIs(caught.exception.reason, RefusalReason.STATE_UNREADABLE)
        finally:
            holder.execute("ROLLBACK")
            holder.close()
        self.assertIs(SqliteT3State(self.t3, timeout=0.5).thread_state(THREAD_A), ThreadState.ACTIVE)

    def test_environment_id_problems_refuse(self):
        state = SqliteT3State(self.t3)
        with self.assertRaises(StateUnavailable) as caught:
            state.environment_id()
        self.assertIs(caught.exception.reason, RefusalReason.ENVIRONMENT_ID_UNAVAILABLE)

        for value in ("..", ".", "env/01", "x" * 300, "env 01"):
            with self.subTest(value=value):
                self.write_environment_id(value)
                with self.assertRaises(StateUnavailable) as caught:
                    SqliteT3State(self.t3).environment_id()
                self.assertIs(caught.exception.reason, RefusalReason.ENVIRONMENT_ID_UNAVAILABLE)

    def test_end_to_end_against_the_synthetic_state_directory(self):
        self.write_environment_id()
        self.write_state_db([(THREAD_A, None, None), (THREAD_B, "2026-12-01T00:00:00Z", None)])
        self.write_process(4242, start=987654, thread_id=THREAD_A)
        self.write_process(4243, start=987655, thread_id=THREAD_B)

        result = bind_observation(
            snapshot([row(4242, 987654), row(4243, 987655)]), path=self.path,
            evidence_reader=lambda pid: linux_process_evidence(pid, self.proc),
            state_reader=SqliteT3State(self.t3), current_boot_id=BOOT, now=NOW,
        )

        self.assertEqual(len(result.bindings), 1)
        self.assertEqual(result.bindings[0].reference, T3ThreadReference(ENVIRONMENT, THREAD_A))
        self.assertEqual(self.reasons(result), [RefusalReason.THREAD_ENDED])


class RuleShapeTests(unittest.TestCase):
    def test_liveness_never_guesses(self):
        from termrecall.t3_binding import _liveness

        key = InstanceKey(BOOT, 10, 100)
        self.assertIs(_liveness(key, BOOT, StubEvidence({10: evidence(100, THREAD_A)})), Liveness.LIVE)
        self.assertIs(_liveness(key, BOOT, StubEvidence({10: evidence(999, THREAD_A)})), Liveness.DEAD)
        self.assertIs(_liveness(key, BOOT, StubEvidence({})), Liveness.DEAD)
        self.assertIs(_liveness(key, OTHER_BOOT, StubEvidence({10: evidence(100, THREAD_A)})), Liveness.DEAD)
        self.assertIs(
            _liveness(key, BOOT, StubEvidence({
                10: EvidenceUnavailable(RefusalReason.PROCESS_EVIDENCE_UNREADABLE, "denied")})),
            Liveness.UNKNOWN,
        )

    def test_evaluate_instance_rejects_an_unusable_tool(self):
        with self.assertRaises(ValueError):
            evaluate_instance(
                InstanceKey(BOOT, 10, 100), "not a name!",
                current_boot_id=BOOT, evidence_reader=StubEvidence({}), state_reader=FakeState(),
            )

    def test_binding_path_follows_the_state_home(self):
        with patch.dict(os.environ, {"XDG_STATE_HOME": "/tmp/example-state"}):
            self.assertEqual(binding_path(), Path("/tmp/example-state/termrecall/t3-bindings.json"))

    def test_load_binding_state_reports_an_unusable_file(self):
        with TemporaryDirectory() as directory:
            path = Path(os.path.realpath(directory)) / "t3-bindings.json"
            path.write_text("{}", encoding="ascii")
            os.chmod(path, 0o600)
            with self.assertRaises(BindingStateError):
                load_binding_state(path)


if __name__ == "__main__":
    unittest.main()
