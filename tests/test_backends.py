# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the dual-backend restore chain (capture → timestamp fallback)."""

from __future__ import annotations

import json
import shlex
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from termrecall.backends import (
    Backend,
    RestoreCandidate,
    candidates_from_capture,
    candidates_from_timestamp,
    relative_time,
    resolve_candidates,
)
from termrecall.model import PiBinding
from termrecall.smart_query import apply_query, parse_query


def _write_codex_rollout(home: Path, session_id: str, cwd: str, *, ts: str = "2026-08-20T10:00:00Z",
                         codex_home: Path | None = None) -> None:
    path = (codex_home or home / ".codex") / "sessions/2026/08/20"
    path.mkdir(parents=True, exist_ok=True)
    meta = {"timestamp": ts, "type": "session_meta", "payload": {"id": session_id, "cwd": cwd}}
    (path / f"rollout-2026-08-20T10-00-00-{session_id}.jsonl").write_text(json.dumps(meta) + "\n")


def test_timestamp_backend_discovers_sessions(tmp_path: Path) -> None:
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    cands = candidates_from_timestamp(tmp_path)
    assert len(cands) == 1
    assert cands[0].tool == "codex"
    assert cands[0].cwd == "/srv/app"
    assert cands[0].session_id == "01a014ef-679a-7e53-9129-decaba38336f"
    assert cands[0].source == "timestamp"


def test_archived_codex_row_explains_native_resume_requirement(tmp_path: Path, monkeypatch) -> None:
    match = resume_adapters.ResumeMatch("codex", resume_adapters._CONTRACTS[1], "probe")
    monkeypatch.setattr(resume_adapters, "find_resume_adapter", lambda tool: match)
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    archive = tmp_path / ".codex/archived_sessions"
    archive.mkdir(parents=True)
    rollout = archive / f"rollout-2026-08-20T10-00-00-{sid}.jsonl"
    rollout.write_text(json.dumps({"type": "session_meta", "payload": {"id": sid, "cwd": "/srv/app"}}) + "\n")

    candidate, = candidates_from_timestamp(tmp_path)
    assert candidate.store == str(archive.parent)
    assert candidate.resume_command == ""
    assert f"env CODEX_HOME={archive.parent} codex unarchive {sid}" in candidate.unavailable_reason


def test_codex_resume_pins_configured_home_and_catalog_identity(tmp_path: Path, monkeypatch) -> None:
    match = resume_adapters.ResumeMatch("codex", resume_adapters._CONTRACTS[1], "probe")
    monkeypatch.setattr(resume_adapters, "find_resume_adapter", lambda tool: match)
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    configured = tmp_path / ".alternate profile"
    _write_codex_rollout(tmp_path, sid, "/work/default")
    default, = candidates_from_timestamp(tmp_path)

    _write_codex_rollout(tmp_path, sid, "/work/configured", codex_home=configured)
    chosen, = candidates_from_timestamp(tmp_path, {"CODEX_HOME": str(configured)})
    assert chosen.session_id == default.session_id == sid
    assert chosen.cwd == "/work/configured"
    assert chosen.store == str(configured)
    assert chosen.item_id != default.item_id
    assert shlex.split(chosen.resume_command) == ["env", f"CODEX_HOME={configured}", "codex", "resume", sid]


def test_generic_history_remains_visible_without_a_probe(tmp_path: Path, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(resume_adapters, "_probe_help_output", lambda tool, resolver: calls.append(tool))
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    folder = tmp_path / ".unknown-agent" / "sessions"
    folder.mkdir(parents=True)
    (folder / f"{sid}.jsonl").write_text(json.dumps({"type": "session", "id": sid, "cwd": "/work"}) + "\n")

    row, = candidates_from_timestamp(tmp_path)
    assert row.tool == "unknown-agent"
    assert row.resume_command == ""
    assert row.unavailable_reason
    assert calls == []


def test_timestamp_backend_surfaces_all_sessions_per_folder(tmp_path: Path) -> None:
    # Multiple sessions in the same folder ALL surface (so multiple tabs in one
    # folder are all restorable), most-recent first.
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app", ts="2026-08-20T09:00:00Z")
    _write_codex_rollout(tmp_path, "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc", "/srv/app", ts="2026-08-20T12:00:00Z")
    cands = candidates_from_timestamp(tmp_path)
    # Both candidates surface (was: only the most-recent).
    assert len(cands) == 2
    # Most-recent first.
    assert cands[0].session_id == "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc"
    assert cands[1].session_id == "01a014ef-679a-7e53-9129-decaba38336f"


def test_timestamp_backend_never_crashes_on_missing_store(tmp_path: Path) -> None:
    # No stores at all — returns empty, doesn't raise.
    assert candidates_from_timestamp(tmp_path) == []


def test_relative_time_renders_ago_strings() -> None:
    assert relative_time("") == "unknown"
    assert relative_time("not-a-date") == "unknown"
    # Recent (a few seconds ago) → just now or Ns ago.
    from datetime import datetime, timezone, timedelta
    recent = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
    assert "ago" in relative_time(recent) or relative_time(recent) == "just now"


def test_auto_falls_back_to_timestamp_when_capture_empty(tmp_path: Path) -> None:
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    cands, source = resolve_candidates(Backend.AUTO, tmp_path, capture_workspace_items=None)
    assert source == "timestamp"
    assert len(cands) == 1


def test_auto_uses_capture_when_available(tmp_path: Path) -> None:
    # A fake capture workspace item.
    class FakeShell:
        command = None
    class FakeItem:
        item_id = "capture-1"
        shell = FakeShell()
        directory = Path("/srv/captured")
    cands, source = resolve_candidates(Backend.AUTO, tmp_path, capture_workspace_items=[FakeItem()])
    assert source == "capture"
    assert len(cands) == 1
    assert cands[0].cwd == "/srv/captured"


def test_capture_helper_uses_only_verified_pi_binding(tmp_path: Path, monkeypatch) -> None:
    cwd = tmp_path / "workspace"
    cwd.mkdir()
    old_id, latest_id = "pi-older", "pi-newer"
    older = _write_pi_session(tmp_path, old_id, str(cwd), stamp="2026-08-20T09:00:00Z",
                              last="2026-08-20T09:10:00Z")
    _write_pi_session(tmp_path, latest_id, str(cwd), stamp="2026-08-20T10:00:00Z",
                      last="2026-08-20T10:10:00Z")
    _stub_pi_probe(monkeypatch)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    command = SimpleNamespace(executable="pi", display="pi")
    unresolved = SimpleNamespace(item_id="unknown", directory=cwd, shell=SimpleNamespace(command=command))
    resolved = SimpleNamespace(
        item_id="bound", directory=cwd,
        shell=SimpleNamespace(command=command, pi_binding=PiBinding(old_id, str(older))),
    )

    unknown, bound = candidates_from_capture([unresolved, resolved])
    assert (unknown.item_id, unknown.session_id, unknown.resume_command) == ("unknown", "", "")
    assert (bound.item_id, bound.session_id) == ("bound", old_id)
    assert shlex.split(bound.resume_command) == ["pi", "--session", str(older)]


def test_capture_pinned_returns_empty_when_capture_unavailable(tmp_path: Path) -> None:
    # Explicit capture mode is strict; only auto may fall back.
    _write_codex_rollout(tmp_path, "01a014ef-679a-7c92-9a3f-1a2b3c4d5e6f", "/srv/app")
    cands, source = resolve_candidates(Backend.CAPTURE, tmp_path, capture_workspace_items=None)
    assert source == "capture"
    assert cands == []


def test_timestamp_pinned_ignores_capture(tmp_path: Path) -> None:
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    class FakeItem:
        item_id = "capture-1"
        class shell: command = None
        directory = Path("/srv/captured")
    cands, source = resolve_candidates(Backend.TIMESTAMP, tmp_path, capture_workspace_items=[FakeItem()])
    assert source == "timestamp"
    assert all(c.source == "timestamp" for c in cands)


# ---------------------------------------------------------------------------
# Task 1: composite selection identity + trustworthy ordering
# ---------------------------------------------------------------------------

from termrecall.adapters import resume as resume_adapters
from termrecall.backends import _resume_command_for, candidate_item_id, order_candidates


def _stub_pi_probe(monkeypatch) -> None:
    """Pin pi's native resume contract without spawning a real ``pi --help``."""
    match = resume_adapters.ResumeMatch("pi", resume_adapters._CONTRACTS[0], "probe")
    monkeypatch.setattr(
        resume_adapters,
        "find_resume_adapter",
        lambda tool: match if tool == "pi" else None,
    )


def _write_pi_session(home: Path, session_id: str, cwd: str, *, stamp: str, last: str,
                      prompt: str = "prompt", root: Path | None = None) -> Path:
    sessions_root = root if root is not None else home / ".pi/agent/sessions"
    directory = root if root is not None else sessions_root / ("--" + cwd.strip("/").replace("/", "-") + "--")
    directory.mkdir(parents=True, exist_ok=True)
    records = [
        {"type": "session", "id": session_id, "cwd": cwd, "timestamp": stamp},
        {"type": "message", "timestamp": stamp,
         "message": {"role": "user", "content": [{"type": "text", "text": prompt}]}},
        {"type": "message", "timestamp": last,
         "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}},
    ]
    path = directory / f"{stamp.replace(':', '-')}_{session_id}.jsonl"
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    return path


def test_same_prefix_pi_ids_select_different_conversations(tmp_path: Path) -> None:
    """Two same-directory conversations sharing an ID prefix stay distinct."""
    common = "019f3cad-aa15-7d4c-8efc-2595db6519"
    first, second = common + "80", common + "81"
    _write_pi_session(tmp_path, first, "/work/api_scraping", stamp="2026-08-20T09:00:00-04:00",
                      last="2026-08-20T09:30:00-04:00", prompt="Continue pagination work")
    _write_pi_session(tmp_path, second, "/work/api_scraping", stamp="2026-08-20T08:00:00Z",
                      last="2026-08-20T12:00:00Z", prompt="Compare the two implementations")
    cands = candidates_from_timestamp(tmp_path)
    assert len(cands) == 2
    assert len({c.item_id for c in cands}) == 2
    assert {c.session_id for c in cands} == {first, second}
    # Newest verified activity first: 09:30-04:00 (13:30Z) beats 12:00Z.
    assert [c.session_id for c in cands] == [first, second]
    assert [c.summary for c in cands] == [
        "Continue pagination work", "Compare the two implementations"
    ]


def test_equal_ids_from_different_stores_are_distinct(tmp_path: Path, monkeypatch) -> None:
    """The same native ID in two profiles yields two selectable rows."""
    _stub_pi_probe(monkeypatch)
    shared = "019f3cad-aa15-7d4c-8efc-2595db651980"
    other_root = tmp_path / "profile with spaces"
    default_path = _write_pi_session(
        tmp_path, shared, "/work/api", stamp="2026-08-20T09:00:00Z",
        last="2026-08-20T09:10:00Z", prompt="profile one",
    )
    configured_path = _write_pi_session(
        tmp_path, shared, "/work/api", stamp="2026-08-20T10:00:00Z",
        last="2026-08-20T10:10:00Z", prompt="profile two", root=other_root,
    )
    env = {"PI_CODING_AGENT_SESSION_DIR": str(other_root)}
    cands = candidates_from_timestamp(tmp_path, env)
    assert len(cands) == 2
    assert len({c.item_id for c in cands}) == 2
    assert {c.session_id for c in cands} == {shared}
    assert {c.store for c in cands} == {"default", str(other_root.resolve())}
    # Both launch targets pin the exact file even when Pi's environment points
    # the default row at a configured store with a matching native ID and cwd.
    by_store = {candidate.store: shlex.split(candidate.resume_command) for candidate in cands}
    assert by_store["default"] == [
        "pi", "--session-dir", str(default_path.parent), "--session", str(default_path)
    ]
    assert by_store[str(other_root)] == [
        "pi", "--session-dir", str(configured_path.parent), "--session", str(configured_path)
    ]


def test_late_transcript_activity_updates_saved_history_query_and_order(tmp_path: Path) -> None:
    """New activity past the initial metadata changes both filtering and order."""
    first, second = "a1b2c3d4e5f60718293a4b5c6d7e8f9001", "a1b2c3d4e5f60718293a4b5c6d7e8f9002"
    _write_pi_session(tmp_path, first, "/work/api", stamp="2026-08-20T10:00:00Z",
                      last="2026-08-20T10:10:00Z", prompt="first")
    path = _write_pi_session(tmp_path, second, "/work/api", stamp="2026-08-20T09:00:00Z",
                             last="2026-08-20T09:10:00Z", prompt="second")
    now = datetime(2026, 8, 21, 12, tzinfo=timezone.utc)
    assert [c.session_id for c in candidates_from_timestamp(tmp_path)] == [first, second]
    with path.open("a") as handle:
        handle.write(json.dumps({
            "type": "message", "timestamp": "2026-08-21T09:30:00-04:00",
            "message": {"role": "user", "content": "late activity"},
        }) + "\n")

    candidates = candidates_from_timestamp(tmp_path)
    assert [c.session_id for c in candidates] == [second, first]
    assert candidates[0].last_activity == "2026-08-21T13:30:00Z"
    query = parse_query("2026-08-21", now=now)
    assert [c.session_id for c in apply_query(candidates, query)] == [second]


def test_resume_command_preserves_paths_with_spaces(monkeypatch) -> None:
    """A synthetic store path with spaces stays a single resume argument."""
    _stub_pi_probe(monkeypatch)
    session_id = "019f3cad-aa15-7d4c-8efc-2595db651980"
    store = "/tmp/termrecall profile with spaces"
    command = _resume_command_for("pi", session_id, store)
    assert shlex.split(command) == [
        "pi", "--session-dir", store, "--session", session_id
    ]


def test_mixed_sqlite_rows_pin_tool_store_and_full_id(tmp_path: Path, monkeypatch) -> None:
    hermes_home = tmp_path / "Hermes home" / "profiles" / "work"
    data_home = tmp_path / "XDG data"
    hermes_home.mkdir(parents=True)
    (data_home / "opencode").mkdir(parents=True)
    hermes_id = "20260821_100000_a1b2c3"
    with sqlite3.connect(hermes_home / "state.db") as conn:
        conn.execute("CREATE TABLE sessions (id text, cwd text, title text, last_activity_at real)")
        conn.execute("INSERT INTO sessions VALUES (?, '/work/api', 'Hermes session', 1787306400)", (hermes_id,))
    with sqlite3.connect(data_home / "opencode" / "opencode.db") as conn:
        conn.execute("CREATE TABLE session (id text, directory text, title text, time_updated integer)")
        conn.execute("INSERT INTO session VALUES ('ses_abc123', '/work/api', 'OpenCode session', 1787306400000)")
    monkeypatch.setattr(resume_adapters, "_probe_help_output", lambda tool, resolver: "  --continue previous session\n  --resume session id\n  --session session id\n")
    original = resume_adapters.find_resume_adapter
    monkeypatch.setattr(resume_adapters, "find_resume_adapter", lambda tool: original(tool, resolver=lambda _: f"/usr/bin/{tool}"))

    env = {"HERMES_HOME": str(hermes_home), "XDG_DATA_HOME": str(data_home)}
    by_tool = {row.tool: shlex.split(row.resume_command) for row in candidates_from_timestamp(tmp_path, env)}
    assert by_tool == {
        "opencode": ["env", f"XDG_DATA_HOME={data_home}", "opencode", "--session", "ses_abc123"],
        "hermes": ["env", f"HERMES_HOME={hermes_home.parent.parent}", "hermes", "--profile", "work", "--resume", hermes_id],
    }


def test_item_id_is_composite_and_bounded() -> None:
    from termrecall.model import MAX_ID_CHARS, Outcome, OutcomeKind

    short = candidate_item_id("pi", "default", "abc")
    assert short == "pi:default:abc"
    long_id = "a" * 400
    bounded = candidate_item_id("pi", "/some/store", long_id)
    assert len(bounded) <= MAX_ID_CHARS
    # Distinct long IDs never collapse to the same selection identity.
    assert bounded != candidate_item_id("pi", "/some/store", "a" * 399 + "b")
    assert candidate_item_id("pi", "/tmp/a", "b:c") != candidate_item_id("pi", "/tmp/a:b", "c")

    store = "/" + "s" * (MAX_ID_CHARS - len("pi:/:abc"))
    assert candidate_item_id("pi", store, "abc") == f"pi:{store}:abc"
    first = candidate_item_id("pi", store + "1", "abc")
    second = candidate_item_id("pi", store + "2", "abc")
    assert first != second
    assert Outcome(first, OutcomeKind.SUCCESS, "tab opened").item_id == first
    assert Outcome(second, OutcomeKind.SUCCESS, "tab opened").item_id == second


def test_unknown_activity_rows_stay_visible_after_dated_rows() -> None:
    dated = RestoreCandidate("pi:default:a", "pi", "a", "/w", "s",
                             "2026-08-20T09:00:00Z", "2026-08-20T09:00:00Z", "r", "timestamp")
    undated = RestoreCandidate("pi:default:b", "pi", "b", "/w", "s", "", "", "r", "timestamp")
    assert [c.item_id for c in order_candidates([undated, dated])] == [
        "pi:default:a", "pi:default:b"
    ]


def test_timestamp_backend_activity_after_head_budget(tmp_path: Path) -> None:
    """Activity appended past the head budget is still the ordering key."""
    older = "01a014ef-679a-7e53-9129-decaba38336f"
    newer = "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc"
    _write_codex_rollout(tmp_path, older, "/srv/app", ts="2026-08-20T10:00:00Z")
    newer_path = tmp_path / ".codex/sessions/2026/08/20" / f"rollout-2026-08-20T10-00-00-{newer}.jsonl"
    with newer_path.open("w") as handle:
        handle.write(json.dumps({"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta",
                                 "payload": {"id": newer, "cwd": "/srv/app"}}) + "\n")
        for _ in range(2500):
            handle.write(json.dumps({"timestamp": "2026-08-20T10:00:00Z", "type": "event_msg",
                                     "payload": {"role": "assistant"}}) + "\n")
        handle.write(json.dumps({"timestamp": "2026-08-25T10:00:00Z", "type": "event_msg",
                                 "payload": {"role": "assistant"}}) + "\n")
    cands = candidates_from_timestamp(tmp_path)
    assert [c.session_id for c in cands] == [newer, older]
    assert cands[0].last_activity == "2026-08-25T10:00:00Z"


@pytest.mark.parametrize("change", ["disappeared", "new-id", "new-project"])
def test_history_rechecks_pi_header_after_approval(tmp_path, monkeypatch, change):
    import io
    from termrecall import smart_restore
    from termrecall.model import Outcome, OutcomeKind

    _stub_pi_probe(monkeypatch)
    store = tmp_path / "store"
    work = tmp_path / "work"
    work.mkdir()
    files = {}
    for sid in ("old", "keep"):
        files[sid] = _write_pi_session(tmp_path, sid, str(work), stamp="2026-08-20T10:00:00Z",
                                       last="2026-08-20T11:00:00Z", prompt=sid, root=store)
    candidates = candidates_from_timestamp(tmp_path, {"PI_CODING_AGENT_SESSION_DIR": str(store)})
    monkeypatch.setattr(smart_restore, "candidates_from_timestamp", lambda _: candidates)
    monkeypatch.setattr(smart_restore, "detect_adapter", lambda: "gnome-terminal")

    class Input(io.StringIO):
        def isatty(self):
            return True

        def readline(self):
            value = super().readline()
            if value == "yes\n":
                if change == "disappeared":
                    files["old"].rename(store / "moved.jsonl")
                else:
                    sid = "other" if change == "new-id" else "old"
                    cwd = work if change == "new-id" else tmp_path
                    files["old"].write_text(json.dumps({"type": "session", "id": sid, "cwd": str(cwd)}) + "\n")
            return value

    class Terminal:
        def plan(self, items):
            return tuple(items)

        def execute(self, actions, attempt_id):
            launched.extend(item.item_id for item in actions)
            return tuple(Outcome(item.item_id, OutcomeKind.SUCCESS, "tab opened") for item in actions)

    launched = []
    monkeypatch.setattr(smart_restore, "create_adapter", lambda _: Terminal())
    stdout, stderr = io.StringIO(), io.StringIO()
    rc = smart_restore.run_smart_restore(Input("1,2\nyes\n"), stdout, stderr)
    assert launched == [next(candidate.item_id for candidate in candidates if candidate.session_id == "keep")]
    assert rc == 1 and "old" in stderr.getvalue()
