# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the universal session-store readers.

Uses hermetic temp dirs so tests never depend on the real user's session stores.
"""

from __future__ import annotations

import json
import io
import os
import sqlite3
from pathlib import Path

import pytest

from termrecall.sessions import (
    SessionRecord,
    find_active_session_id,
    find_sessions_for_cwd,
    list_sessions,
    _read_codex_sessions,
    _read_pi_sessions,
    _read_opencode_sessions,
)


def _write_codex_rollout(home: Path, session_id: str, cwd: str, *, ts: str = "2026-08-20T10:00:00.000Z") -> Path:
    """Create a codex rollout file with a session_meta record."""
    path = home / ".codex/sessions/2026/08/20"
    path.mkdir(parents=True, exist_ok=True)
    fname = f"rollout-2026-08-20T10-00-00-{session_id}.jsonl"
    fpath = path / fname
    meta = {"timestamp": ts, "type": "session_meta", "payload": {"id": session_id, "cwd": cwd, "thread_name": "test"}}
    fpath.write_text(json.dumps(meta) + "\n")
    return fpath


def _write_pi_session(home: Path, session_id: str, cwd: str, *, ts: str = "2026-08-20T10-00-00-000Z") -> Path:
    """Create a pi session file in a cwd-derived slug directory."""
    slug = "--" + cwd.strip("/").replace("/", "-") + "--"
    sdir = home / ".pi/agent/sessions" / slug
    sdir.mkdir(parents=True, exist_ok=True)
    fname = f"{ts}_{session_id}.jsonl"
    fpath = sdir / fname
    fpath.write_text("{}\n")
    return fpath


def _write_opencode_db(home: Path, sessions: list[tuple[str, str, str]]) -> None:
    """Create an opencode SQLite DB with session rows (id, directory, title)."""
    dbdir = home / ".local/share/opencode"
    dbdir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(dbdir / "opencode.db"))
    conn.execute("CREATE TABLE session (id text PRIMARY KEY, directory text, title text, updated_at text)")
    for sid, directory, title in sessions:
        conn.execute("INSERT INTO session (id, directory, title, updated_at) VALUES (?,?,?,?)",
                     (sid, directory, title, "2026-08-20T10:00:00Z"))
    conn.commit()
    conn.close()


def test_codex_reader_extracts_id_and_cwd(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    records = _read_codex_sessions(tmp_path)
    assert len(records) == 1
    r = records[0]
    assert r.tool == "codex"
    assert r.session_id == "01a014ef-679a-7e53-9129-decaba38336f"
    assert r.cwd == "/srv/app"
    assert r.title == "test"


def test_codex_reader_normalizes_file_uri_cwd(tmp_path: Path) -> None:
    """codex stores cwd as file:// URI in some versions; normalize it."""
    path = tmp_path / ".codex/sessions/2026/08/20"
    path.mkdir(parents=True)
    meta = {"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta",
            "payload": {"id": "01a014ef-679a-7e53-9129-decaba38336f", "cwd": "file:///srv/app"}}
    (path / "rollout-2026-08-20T10-00-00-01a014ef-679a-7e53-9129-decaba38336f.jsonl").write_text(json.dumps(meta) + "\n")
    records = _read_codex_sessions(tmp_path)
    assert records[0].cwd == "/srv/app"


def test_pi_reader_extracts_id_and_cwd(tmp_path: Path) -> None:
    _write_pi_session(tmp_path, "019f3cad-aa15-7d4c-8efc-2595db651980", "/home/user/myproject")
    records = _read_pi_sessions(tmp_path)
    assert len(records) == 1
    r = records[0]
    assert r.tool == "pi"
    assert r.session_id == "019f3cad-aa15-7d4c-8efc-2595db651980"
    assert r.cwd == "/home/user/myproject"


def test_opencode_reader_reads_session_table(tmp_path: Path) -> None:
    _write_opencode_db(tmp_path, [("sess-1", "/srv/app", "My App")])
    records = _read_opencode_sessions(tmp_path)
    assert len(records) == 1
    r = records[0]
    assert r.tool == "opencode"
    assert r.session_id == "sess-1"
    assert r.cwd == "/srv/app"
    assert r.title == "My App"


def test_opencode_reads_time_updated_from_xdg_store(tmp_path: Path) -> None:
    data = tmp_path / "alternate?data"
    directory = data / "opencode"
    directory.mkdir(parents=True)
    with sqlite3.connect(directory / "opencode.db") as conn:
        conn.execute("CREATE TABLE session (id text, directory text, title text, time_created integer, time_updated integer)")
        conn.execute("INSERT INTO session VALUES ('ses_abc123', '/work/api', 'Current work', 1787220000000, 1787306400125)")

    record, = list_sessions("opencode", home=lambda: tmp_path, env={"XDG_DATA_HOME": str(data)})
    assert (record.session_id, record.cwd, record.title) == ("ses_abc123", "/work/api", "Current work")
    assert parse_activity(record.last_activity) == parse_activity(1787306400125)
    assert record.store == str(directory / "opencode.db")


def test_hermes_discovers_profile_scoped_ids_and_message_recency(tmp_path: Path) -> None:
    root = tmp_path / "hermes root"
    active = root / "profiles" / "work"
    for profile, title in ((root, "Default work"), (active, "Profile work")):
        profile.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(profile / "state.db") as conn:
            conn.execute("CREATE TABLE sessions (id text, cwd text, title text, started_at real, last_activity_at real)")
            conn.executemany("INSERT INTO sessions VALUES (?, '/work/api', ?, 1787220000, 1787306400)",
                             [("20260821_100000_a1b2c3", title), ("20260821_100000_a1b2c4", title)])
            conn.execute("CREATE TABLE messages (session_id text, timestamp real)")
            conn.execute("INSERT INTO messages VALUES ('20260821_100000_a1b2c3', 1787306460.25)")
    corrupt = root / "profiles" / "unreadable"
    corrupt.mkdir()
    (corrupt / "state.db").write_text("not a database")

    records = list_sessions("hermes", home=lambda: tmp_path, env={"HERMES_HOME": str(active)})
    assert len(records) == 4
    assert {record.cwd for record in records} == {"/work/api"}
    assert {record.session_id for record in records} == {"20260821_100000_a1b2c3", "20260821_100000_a1b2c4"}
    assert len({record.store for record in records}) == 2
    latest = [record for record in records if record.session_id.endswith("a1b2c3")]
    assert {parse_activity(record.last_activity) for record in latest} == {parse_activity(1787306460.25)}


def test_find_sessions_for_cwd_returns_multiple_ordered(tmp_path: Path) -> None:
    """Multi-session: same cwd, multiple sessions, most-recent first."""
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app", ts="2026-08-20T09:00:00.000Z")
    _write_codex_rollout(tmp_path, "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc", "/srv/app", ts="2026-08-20T12:00:00.000Z")
    matches = find_sessions_for_cwd("/srv/app", home=lambda: tmp_path)
    assert len(matches) == 2
    # Most recent first (12:00 > 09:00).
    assert matches[0].session_id == "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc"
    assert matches[1].session_id == "01a014ef-679a-7e53-9129-decaba38336f"


def test_find_sessions_for_cwd_filters_by_exact_cwd(tmp_path: Path) -> None:
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    _write_codex_rollout(tmp_path, "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc", "/srv/other")
    matches = find_sessions_for_cwd("/srv/app", home=lambda: tmp_path)
    assert len(matches) == 1
    assert matches[0].session_id == "01a014ef-679a-7e53-9129-decaba38336f"


def test_find_active_session_id_reads_env(monkeypatch) -> None:
    monkeypatch.setenv("CODEX_SESSION_ID", "01a014ef-679a-7e53-9129-decaba38336f")
    assert find_active_session_id("codex") == "01a014ef-679a-7e53-9129-decaba38336f"


def test_find_active_session_id_returns_none_for_tools_without_env(monkeypatch) -> None:
    monkeypatch.delenv("CODEX_SESSION_ID", raising=False)
    assert find_active_session_id("codex") is None
    assert find_active_session_id("pi") is None
    assert find_active_session_id("hermes") is None


def test_list_sessions_across_all_tools(tmp_path: Path) -> None:
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    _write_pi_session(tmp_path, "019f3cad-aa15-7d4c-8efc-2595db651980", "/srv/app")
    all_sessions = list_sessions(home=lambda: tmp_path)
    assert len(all_sessions) == 2
    tools = {r.tool for r in all_sessions}
    assert tools == {"codex", "pi"}


def test_readers_handle_missing_store_gracefully(tmp_path: Path) -> None:
    """No session dir at all → empty list, no crash."""
    assert _read_codex_sessions(tmp_path) == []
    assert _read_pi_sessions(tmp_path) == []
    assert _read_opencode_sessions(tmp_path) == []
    assert list_sessions(home=lambda: tmp_path) == []


def test_readers_handle_corrupt_file_gracefully(tmp_path: Path) -> None:
    """A malformed rollout file is skipped, not fatal."""
    path = tmp_path / ".codex/sessions/2026/08/20"
    path.mkdir(parents=True)
    (path / "rollout-2026-08-20T10-00-00-01a014ef-679a-7e53-9129-decaba38336f.jsonl").write_text("not json\n")
    assert _read_codex_sessions(tmp_path) == []


# ---------------------------------------------------------------------------
# Generic discovery (auto-detects unknown agent tools)
# ---------------------------------------------------------------------------

def _write_generic_jsonl_session(home: Path, tool: str, session_id: str, cwd: str, *, records: list[dict] | None = None) -> Path:
    """Write a session file for a fake tool in ~/.<tool>/sessions/."""
    sdir = home / f".{tool}" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    fpath = sdir / f"{session_id}.jsonl"
    lines = records if records is not None else [
        {"type": "mode", "sessionId": session_id},
        {"type": "user", "cwd": cwd, "text": "hi"},
    ]
    fpath.write_text("".join(json.dumps(r) + "\n" for r in lines))
    return fpath


def test_generic_discovery_detects_unknown_tool(tmp_path: Path) -> None:
    """A tool TermRecall has never heard of (deepseek) is auto-detected."""
    _write_generic_jsonl_session(tmp_path, "deepseek", "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f", "/srv/ds")
    sessions = list_sessions(home=lambda: tmp_path)
    ds = [r for r in sessions if r.tool == "deepseek"]
    assert len(ds) == 1
    assert ds[0].session_id == "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f"
    assert ds[0].cwd == "/srv/ds"


def test_generic_discovery_extracts_cwd_from_later_record(tmp_path: Path) -> None:
    """claude-code puts mode markers first; cwd appears on a later record."""
    sid = "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f"
    _write_generic_jsonl_session(tmp_path, "claudelike", sid, "/srv/cl", records=[
        {"type": "last-prompt", "leafUuid": "x", "sessionId": sid},
        {"type": "mode", "mode": "normal", "sessionId": sid},
        {"type": "permission-mode", "permissionMode": "auto", "sessionId": sid},
        {"type": "user", "cwd": "/srv/cl", "text": "hello"},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    cl = [r for r in sessions if r.tool == "claudelike"]
    assert len(cl) == 1
    assert cl[0].cwd == "/srv/cl"


def test_generic_discovery_normalizes_file_uri_cwd(tmp_path: Path) -> None:
    sid = "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f"
    _write_generic_jsonl_session(tmp_path, "myagent", sid, "ignored", records=[
        {"sessionId": sid, "cwd": "file:///srv/uri"},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    assert sessions[0].cwd == "/srv/uri"


def test_generic_discovery_falls_back_to_filename_uuid(tmp_path: Path) -> None:
    """A session file with no parseable id-in-record still yields the filename UUID."""
    sid = "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f"
    sdir = tmp_path / ".futureagent" / "sessions"
    sdir.mkdir(parents=True)
    (sdir / f"{sid}.jsonl").write_text("not json at all\n")
    sessions = list_sessions(home=lambda: tmp_path)
    fa = [r for r in sessions if r.tool == "futureagent"]
    assert len(fa) == 1
    assert fa[0].session_id == sid


def test_generic_discovery_skips_non_agent_dotdirs(tmp_path: Path) -> None:
    """~/.cache etc. are not scanned for sessions."""
    (tmp_path / ".cache" / "sub").mkdir(parents=True)
    (tmp_path / ".cache" / "sub" / "0a73a2fd-0351-7c92-9a3f-1a2b3c4d5e6f.jsonl").write_text("{}\n")
    assert list_sessions(home=lambda: tmp_path) == []


def test_generic_discovery_dedups_with_explicit_readers(tmp_path: Path, monkeypatch) -> None:
    """If a tool has both an explicit reader and generic files, no duplicates."""
    # codex rollout (explicit reader)
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    sessions = list_sessions(home=lambda: tmp_path)
    codex = [r for r in sessions if r.tool == "codex"]
    # Each session appears exactly once.
    assert len(codex) == len({r.session_id for r in codex})


# ---------------------------------------------------------------------------
# Session summary (rich context: first real user prompt + timestamps)
# ---------------------------------------------------------------------------

def _write_codex_rollout_with_records(home: Path, session_id: str, cwd: str, records: list[dict]) -> Path:
    """Write a codex-style rollout file with arbitrary records."""
    path = home / ".codex/sessions/2026/08/20"
    path.mkdir(parents=True, exist_ok=True)
    fpath = path / f"rollout-2026-08-20T10-00-00-{session_id}.jsonl"
    fpath.write_text("".join(json.dumps(r) + "\n" for r in records))
    return fpath


def test_summary_extracts_first_real_user_prompt(tmp_path: Path) -> None:
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    _write_codex_rollout_with_records(tmp_path, sid, "/srv/app", [
        {"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta", "payload": {"id": sid, "cwd": "/srv/app"}},
        {"timestamp": "2026-08-20T10:01:00Z", "type": "event_msg", "payload": {"role": "user", "content": [{"type": "input_text", "text": "<environment_context>\n  <cwd>/srv/app</cwd>"}]}},
        {"timestamp": "2026-08-20T10:02:00Z", "type": "event_msg", "payload": {"role": "user", "content": [{"type": "input_text", "text": "fix the login bug"}]}},
        {"timestamp": "2026-08-20T10:30:00Z", "type": "event_msg", "payload": {"role": "assistant", "content": [{"type": "output_text", "text": "done"}]}},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    assert len(sessions) == 1
    r = sessions[0]
    assert r.summary == "fix the login bug"
    assert r.first_activity == "2026-08-20T10:00:00Z"
    assert r.last_activity == "2026-08-20T10:30:00Z"
    assert r.record_count == 4


def test_summary_skips_codex_agent_history_preamble(tmp_path: Path) -> None:
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    _write_codex_rollout_with_records(tmp_path, sid, "/srv/app", [
        {"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta", "payload": {"id": sid, "cwd": "/srv/app"}},
        {"timestamp": "2026-08-20T10:01:00Z", "type": "event_msg", "payload": {"role": "user", "content": [{"type": "input_text", "text": "The following is the Codex agent history whose request action you are assessing."}]}},
        {"timestamp": "2026-08-20T10:02:00Z", "type": "event_msg", "payload": {"role": "user", "content": [{"type": "input_text", "text": "review this PR"}]}},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    assert sessions[0].summary == "review this PR"


def test_summary_extracts_claude_style_nested_message(tmp_path: Path) -> None:
    """Claude-style tools nest user text under message.content (generic scanner).

    ``.claude`` itself has a dedicated reader; an unknown tool exercises the generic path.
    """
    sid = "8c9c7be7-0aa4-4d8f-85c5-5cab292766f0"
    _write_generic_jsonl_session(tmp_path, "claudelike", sid, "/srv/cl", records=[
        {"type": "mode", "sessionId": sid, "timestamp": "2026-07-10T07:00:00Z"},
        {"type": "user", "sessionId": sid, "timestamp": "2026-07-10T07:01:00Z",
         "message": {"content": [{"type": "text", "text": "build the dashboard"}]}},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    assert sessions[0].summary == "build the dashboard"
    assert sessions[0].first_activity == "2026-07-10T07:00:00Z"
    assert sessions[0].last_activity == "2026-07-10T07:01:00Z"


def test_summary_empty_when_no_real_prompt(tmp_path: Path) -> None:
    """A session with only assistant/metadata records has an empty summary."""
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    _write_codex_rollout_with_records(tmp_path, sid, "/srv/app", [
        {"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta", "payload": {"id": sid, "cwd": "/srv/app"}},
        {"timestamp": "2026-08-20T10:01:00Z", "type": "event_msg", "payload": {"role": "assistant", "content": [{"type": "output_text", "text": "hello"}]}},
    ])
    sessions = list_sessions(home=lambda: tmp_path)
    assert sessions[0].summary == ""
    assert sessions[0].record_count == 2


# ---------------------------------------------------------------------------
# pi summary extraction (message.content[].text, nested under "message")
# ---------------------------------------------------------------------------

def _write_pi_nested_message_session(home: Path, session_id: str, cwd: str, first_msg: str) -> None:
    """Write a pi-style session where the user turn is nested under
    record["message"]["role"]=="user" + record["message"]["content"][].text."""
    slug = "--" + cwd.strip("/").replace("/", "-") + "--"
    sdir = home / ".pi/agent/sessions" / slug
    sdir.mkdir(parents=True, exist_ok=True)
    records = [
        {"type": "session", "id": session_id, "cwd": cwd, "timestamp": "2026-08-20T10:00:00Z"},
        {"type": "message", "id": "m1", "timestamp": "2026-08-20T10:01:00Z",
         "message": {"role": "user", "content": [{"type": "text", "text": first_msg}]}},
    ]
    (sdir / f"2026-08-20T10-00-00-000Z_{session_id}.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in records))


def test_pi_summary_extracts_nested_message_content(tmp_path: Path) -> None:
    """pi nests user text under record.message.content[].text; the summary
    scanner must read it there, not at the top level."""
    sid = "01a01518-be23-71da-a6c9-df192b278fa6"
    _write_pi_nested_message_session(tmp_path, sid, "/srv/api", "=== IP: 111.228.37.42 ===")
    sessions = list_sessions(home=lambda: tmp_path)
    pi = [r for r in sessions if r.tool == "pi"]
    assert len(pi) == 1
    assert pi[0].summary == "=== IP: 111.228.37.42 ==="


# ---------------------------------------------------------------------------
# Task 1: source-scoped selection identity + trustworthy activity
# ---------------------------------------------------------------------------

from termrecall import sessions as sessions_module
from termrecall.sessions import (
    clean_preview,
    last_activity_from_tail,
    normalize_activity,
    parse_activity,
    pi_session_roots,
    sort_records_by_activity,
)


def _write_pi_header_session(
    home: Path,
    session_id: str,
    cwd: str,
    *,
    records: list[dict] | None = None,
    slug: str | None = None,
    session_dir: Path | None = None,
    stamp: str = "2026-08-20T10-00-00-000Z",
) -> Path:
    """Write a pi session whose header carries the native id and real cwd."""
    root = session_dir if session_dir is not None else home / ".pi/agent/sessions"
    directory = root / (slug or ("--" + cwd.strip("/").replace("/", "-") + "--"))
    directory.mkdir(parents=True, exist_ok=True)
    body = records if records is not None else [
        {"type": "session", "version": 3, "id": session_id, "cwd": cwd,
         "timestamp": "2026-08-20T10:00:00.000Z"},
        {"type": "message", "id": "a1", "timestamp": "2026-08-20T10:01:00.000Z",
         "message": {"role": "user", "content": [{"type": "text", "text": "first prompt"}]}},
    ]
    path = directory / f"{stamp}_{session_id}.jsonl"
    path.write_text("".join(json.dumps(record) + "\n" for record in body))
    return path


def test_pi_same_prefix_ids_remain_distinct(tmp_path: Path) -> None:
    """Two sessions sharing an ID prefix must not collapse into one row."""
    common = "019f3cad-aa15-7d4c-8efc-2595db6519"
    first, second = common + "80", common + "81"
    _write_pi_header_session(tmp_path, first, "/work/api_scraping", stamp="2026-08-20T10-00-00-000Z")
    _write_pi_header_session(tmp_path, second, "/work/api_scraping", stamp="2026-08-20T11-00-00-000Z")
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "pi"]
    assert sorted(r.session_id for r in records) == sorted([first, second])
    # Full native IDs are preserved verbatim (no truncation).
    assert {r.session_id for r in records} == {first, second}


def test_same_id_in_two_pi_profiles_stays_two_records(tmp_path: Path, monkeypatch) -> None:
    """The same native ID in two configured stores is two distinct rows."""
    shared = "019f3cad-aa15-7d4c-8efc-2595db651980"
    default_path = _write_pi_header_session(tmp_path, shared, "/work/default")
    other_root = tmp_path / "configured-sessions"
    configured_path = _write_pi_header_session(
        tmp_path, shared, "/work/configured", session_dir=other_root
    )
    env = {"PI_CODING_AGENT_SESSION_DIR": str(other_root)}
    records = [r for r in list_sessions(home=lambda: tmp_path, env=env) if r.tool == "pi"]
    assert len(records) == 2
    assert {r.store for r in records} == {"default", str(other_root.resolve())}
    assert {r.source_path for r in records} == {str(default_path), str(configured_path)}


def test_pi_roots_follow_documented_precedence(tmp_path: Path) -> None:
    """--session-dir is CLI-only; env, then settings, then default are found."""
    settings_root = tmp_path / "settings-sessions"
    env_root = tmp_path / "env-sessions"
    agent_dir = tmp_path / ".pi/agent"
    agent_dir.mkdir(parents=True)
    (agent_dir / "settings.json").write_text(json.dumps({"sessionDir": str(settings_root)}))
    roots = pi_session_roots(tmp_path, {})
    assert roots == (
        (str(settings_root), settings_root.resolve()),
        ("default", (agent_dir / "sessions").resolve()),
    )
    roots_with_env = pi_session_roots(
        tmp_path, {"PI_CODING_AGENT_SESSION_DIR": str(env_root)}
    )
    assert [path for _, path in roots_with_env] == [
        env_root.resolve(), settings_root.resolve(), (agent_dir / "sessions").resolve()
    ]
    # A relative settings value is not discoverable (resolved from the cwd).
    (agent_dir / "settings.json").write_text(json.dumps({"sessionDir": "relative-sessions"}))
    assert [key for key, _ in pi_session_roots(tmp_path, {})] == ["default"]


def test_pi_reader_uses_stored_cwd_and_custom_session_id(tmp_path: Path) -> None:
    """The header's cwd/id win over an ambiguous slug and a UUID-shaped name."""
    file_id = "019f3cad-aa15-7d4c-8efc-2595db651980"
    _write_pi_header_session(
        tmp_path, file_id, "/work/ideas_to_practical/implementation",
        slug="--ambiguous--",
        records=[{"type": "session", "id": "custom-session_id.7",
                  "cwd": "/work/ideas_to_practical/implementation"}],
    )
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "pi"]
    assert len(records) == 1
    assert records[0].session_id == "custom-session_id.7"
    assert records[0].cwd == "/work/ideas_to_practical/implementation"


def test_codex_reader_prefers_native_header_identity(tmp_path: Path) -> None:
    file_id = "019f3cad-aa15-7d4c-8efc-2595db651980"
    header_id = "019f3cad-aa15-7d4c-8efc-2595db651981"
    _write_codex_rollout_with_records(tmp_path, file_id, "/work", [
        {"type": "session_meta", "payload": {"id": header_id, "cwd": "/work"}},
    ])
    records = list_sessions("codex", home=lambda: tmp_path)
    assert [record.session_id for record in records] == [header_id]


def test_pi_default_layout_without_header_still_reports_record(tmp_path: Path) -> None:
    """Legacy pi files with no header keep their filename id (slug cwd fallback)."""
    sid = "019f3cad-aa15-7d4c-8efc-2595db651980"
    slug = "--home-user-myproject--"
    directory = tmp_path / ".pi/agent/sessions" / slug
    directory.mkdir(parents=True)
    (directory / f"2026-08-20T10-00-00-000Z_{sid}.jsonl").write_text("{}\n")
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "pi"]
    assert len(records) == 1
    assert records[0].session_id == sid
    assert records[0].cwd == "/home/user/myproject"


def test_prompt_after_early_scan_budget_is_still_found(tmp_path: Path) -> None:
    """A real prompt beyond the old 40-record window must still be the preview."""
    sid = "01a01518-be23-71da-a6c9-df192b278fa6"
    filler = [
        {"type": "message", "id": f"m{index}", "parentId": None,
         "timestamp": "2026-08-20T10:00:00Z",
         "message": {"role": "assistant", "content": [{"type": "text", "text": "ok"}]}}
        for index in range(300)
    ]
    prompt = {"type": "message", "id": "late", "parentId": None,
              "timestamp": "2026-08-20T10:05:00Z",
              "message": {"role": "user", "content": [{"type": "text", "text": "late real prompt"}]}}
    _write_pi_header_session(
        tmp_path, sid, "/work/late",
        records=[{"type": "session", "id": sid, "cwd": "/work/late",
                  "timestamp": "2026-08-20T10:00:00Z"}, *filler, prompt],
    )
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "pi"]
    assert records[0].summary == "late real prompt"


def test_activity_after_early_scan_budget_is_reported(tmp_path: Path) -> None:
    """Records appended far past the head budget still set last activity."""
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    path = _write_codex_rollout_with_records(tmp_path, sid, "/srv/app", [
        {"timestamp": "2026-08-20T10:00:00Z", "type": "session_meta",
         "payload": {"id": sid, "cwd": "/srv/app"}},
    ])
    with path.open("a") as handle:
        for index in range(2500):
            handle.write(json.dumps({
                "timestamp": "2026-08-20T11:00:00Z", "type": "event_msg",
                "payload": {"role": "assistant", "content": [{"type": "output_text", "text": "x" * 40}]},
            }) + "\n")
        handle.write(json.dumps({"timestamp": "2026-09-01T23:45:00Z", "type": "event_msg",
                                 "payload": {"role": "assistant"}}) + "\n")
    records = list_sessions(home=lambda: tmp_path)
    assert len(records) == 1
    assert records[0].last_activity == "2026-09-01T23:45:00Z"
    assert records[0].first_activity == "2026-08-20T10:00:00Z"


def test_pi_title_edits_do_not_replace_message_activity(tmp_path: Path) -> None:
    sid = "019f3cad-aa15-7d4c-8efc-2595db651980"
    records = [
        {"type": "session", "id": sid, "cwd": "/work/api", "timestamp": "2026-08-20T10:00:00Z"},
        {"type": "session_info", "name": "Old title", "timestamp": "2026-08-20T10:01:00Z"},
        *({"type": "thinking_level_change", "timestamp": "2026-08-20T10:02:00Z"} for _ in range(2500)),
        {"type": "message", "timestamp": "2026-08-21T09:30:00Z",
         "message": {"role": "assistant", "content": []}},
        {"type": "message", "timestamp": "2026-08-21T09:00:00Z",
         "message": {"role": "user", "content": "Earlier message"}},
        {"type": "session_info", "name": "Current title", "timestamp": "2026-08-23T07:00:00Z"},
    ]
    path = _write_pi_header_session(tmp_path, sid, "/work/api", records=records)
    record, = list_sessions("pi", home=lambda: tmp_path)
    assert record.last_activity == "2026-08-21T09:30:00Z"
    assert record.title == "Current title"

    with path.open("a") as handle:
        handle.write(json.dumps({"type": "session_info", "name": "", "timestamp": "2026-08-24T00:00:00Z"}) + "\n")
    record, = list_sessions("pi", home=lambda: tmp_path)
    assert record.last_activity == "2026-08-21T09:30:00Z"
    assert record.title == ""


def test_tail_scan_handles_truncated_malformed_and_long_final_records(tmp_path: Path) -> None:
    good = tmp_path / "good.jsonl"
    good.write_text('{"timestamp": "2026-08-20T10:00:00Z"}\n{"timestamp": "2026-08-20T11:00:00Z"}\n')
    assert last_activity_from_tail(good) == "2026-08-20T11:00:00Z"

    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text(
        '{"timestamp": "2026-08-20T10:00:00Z"}\n'
        '{"timestamp": "2026-08-20T11:00:00Z"}\n'
        "not json at all\n"
    )
    assert last_activity_from_tail(malformed) == "2026-08-20T11:00:00Z"

    long_final = tmp_path / "long.jsonl"
    big = json.dumps({"timestamp": "2026-08-21T09:30:00Z", "type": "event_msg",
                      "payload": {"text": "z" * 300_000}})
    long_final.write_text('{"timestamp": "2026-08-20T10:00:00Z"}\n' + big + "\n")
    assert last_activity_from_tail(long_final) == "2026-08-21T09:30:00Z"

    unknown = tmp_path / "unknown.jsonl"
    unknown.write_text("garbage\n" * 3)
    assert last_activity_from_tail(unknown) == ""


def test_head_scan_has_one_byte_budget_for_oversized_lines() -> None:
    line = b"x" * sessions_module._HEAD_LINE_MAX_BYTES + b"\n"
    stream = io.BytesIO(line * 3)
    assert list(sessions_module._iter_head_lines(stream)) == []
    assert stream.tell() <= sessions_module._HEAD_SCAN_BYTES


def test_activity_offsets_are_normalized_to_utc() -> None:
    """A stored +05:00 offset must not sort as if it were UTC text."""
    assert normalize_activity("2026-08-20T12:00:00+05:00") == "2026-08-20T07:00:00Z"
    assert normalize_activity("2026-08-20T01:00:00-05:00") == "2026-08-20T06:00:00Z"
    assert normalize_activity("2026-08-20T07:00:00Z") == "2026-08-20T07:00:00Z"
    assert normalize_activity(1770000000) == normalize_activity(1770000000000)
    assert normalize_activity("not-a-time") == ""
    assert parse_activity("2026-08-20T07:00:00") == parse_activity("2026-08-20T07:00:00Z")


def test_records_with_offsets_order_by_instant(tmp_path: Path) -> None:
    early = "01a014ef-679a-7e53-9129-decaba38336f"
    later = "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc"
    _write_codex_rollout_with_records(tmp_path, early, "/srv/app", [
        {"timestamp": "2026-08-20T01:00:00-05:00", "type": "session_meta",
         "payload": {"id": early, "cwd": "/srv/app"}},
    ])
    _write_codex_rollout_with_records(tmp_path, later, "/srv/app", [
        {"timestamp": "2026-08-20T12:00:00+05:00", "type": "session_meta",
         "payload": {"id": later, "cwd": "/srv/app"}},
    ])
    records = list_sessions(home=lambda: tmp_path)
    # 01:00-05:00 == 06:00Z; 12:00+05:00 == 07:00Z, so "later" is newer even
    # though its raw string sorts first.
    ordered = sort_records_by_activity(records)
    assert [r.session_id for r in ordered] == [later, early]


def test_preview_is_single_line_without_control_characters() -> None:
    assert clean_preview("line one\nline two\ttabbed\x1b[31m") == "line one line two tabbed [31m"
    assert clean_preview("x" * 500) == "x" * 160


# ---------------------------------------------------------------------------
# Codex: archived listing and index-backed activity
# ---------------------------------------------------------------------------

def _write_codex_state_db(home: Path, rows: list[dict]) -> Path:
    import sqlite3
    codex_home = home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    db = codex_home / "state_5.sqlite"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE threads (id text PRIMARY KEY, cwd text, title text, "
        "first_user_message text, archived integer, created_at_ms integer, "
        "updated_at_ms integer, recency_at_ms integer, rollout_path text)"
    )
    for row in rows:
        conn.execute(
            "INSERT INTO threads (id, cwd, title, first_user_message, archived, "
            "created_at_ms, updated_at_ms, recency_at_ms, rollout_path) VALUES (?,?,?,?,?,?,?,?,?)",
            (row["id"], row.get("cwd", "/srv/old"), row.get("title", ""), row.get("preview", ""),
             row.get("archived", 0), row.get("created_ms", 0), row.get("updated_ms", 0),
             row.get("recency_ms", 0), row.get("rollout_path", "")),
        )
    conn.commit()
    conn.close()
    return db


def test_codex_archived_session_is_discoverable_from_index(tmp_path: Path) -> None:
    """An archived thread known only to the local index still yields a row."""
    archived_id = "019f6a52-17bb-7bb0-94aa-a6c59574e7c0"
    active_id = "01a014f7-934a-7dd2-95fc-5ecfbb2eeafc"
    _write_codex_rollout(tmp_path, active_id, "/srv/active")
    _write_codex_state_db(tmp_path, [
        {"id": archived_id, "cwd": "/srv/archived", "title": "old chat",
         "archived": 1, "updated_ms": 1770000000000},
    ])
    records = {r.session_id: r for r in list_sessions(home=lambda: tmp_path) if r.tool == "codex"}
    assert archived_id in records
    archived = records[archived_id]
    assert archived.cwd == "/srv/archived"
    assert archived.title == "old chat"
    assert archived.store == str(tmp_path / ".codex")
    assert archived.last_activity == normalize_activity(1770000000000)


def test_codex_archived_rollout_in_archive_dir_is_read(tmp_path: Path) -> None:
    sid = "019f7c8a-2b31-7a10-8b25-1234567890ab"
    archive = tmp_path / ".codex/archived_sessions"
    archive.mkdir(parents=True)
    (archive / f"rollout-2026-07-16T15-16-32-{sid}.jsonl").write_text(
        json.dumps({"timestamp": "2026-07-16T15:16:32Z", "type": "session_meta",
                    "payload": {"id": sid, "cwd": "/srv/archive"}}) + "\n"
    )
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "codex"]
    assert [r.session_id for r in records] == [sid]
    assert records[0].cwd == "/srv/archive"
    assert records[0].store == str(archive.parent)
    assert records[0].unavailable_reason.startswith("Archived in Codex.")


def test_codex_session_index_supplies_title_and_activity(tmp_path: Path) -> None:
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    _write_codex_rollout(tmp_path, sid, "/srv/app", ts="2026-08-20T09:00:00Z")
    index = tmp_path / ".codex/session_index.jsonl"
    index.write_text(json.dumps({"id": sid, "thread_name": "Pagination work",
                                 "updated_at": "2026-08-22T08:00:00Z"}) + "\n")
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "codex"]
    assert len(records) == 1
    assert records[0].title == "Pagination work"
    assert records[0].last_activity == "2026-08-22T08:00:00Z"


def test_unsupported_codex_db_schema_degrades_to_file_reader(tmp_path: Path) -> None:
    """A newer/unknown Codex schema is skipped, never fatal."""
    import sqlite3
    sid = "01a014ef-679a-7e53-9129-decaba38336f"
    _write_codex_rollout(tmp_path, sid, "/srv/app")
    db = tmp_path / ".codex/state_9.sqlite"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE threads (identifier text, working_directory text)")
    conn.execute("INSERT INTO threads VALUES ('x', '/srv/x')")
    conn.commit()
    conn.close()
    records = [r for r in list_sessions(home=lambda: tmp_path) if r.tool == "codex"]
    assert [r.session_id for r in records] == [sid]


# --- Claude Code (synthetic fixtures only) ---------------------------------

import re as _re

_CLAUDE_ID = "aaaaaaaa-1111-4222-8333-bbbbbbbbbbbb"


def _write_claude_session(home: Path, cwd: str, session_id: str, records: list[dict] | None = None) -> Path:
    slug = _re.sub(r"[^A-Za-z0-9]", "-", cwd)
    directory = home / ".claude" / "projects" / slug
    directory.mkdir(parents=True, exist_ok=True)
    base = {"cwd": cwd, "sessionId": session_id}
    records = records if records is not None else [
        {"type": "queue-operation", "sessionId": session_id, "timestamp": "2026-11-01T10:00:00.000Z"},
        {**base, "type": "attachment", "timestamp": "2026-11-01T10:00:01.000Z"},
        {**base, "type": "user", "isMeta": True, "timestamp": "2026-11-01T10:00:02.000Z",
         "message": {"role": "user", "content": "<local-command-caveat>ignore</local-command-caveat>"}},
        {**base, "type": "user", "timestamp": "2026-11-01T10:00:03.000Z",
         "message": {"role": "user", "content": [{"type": "text", "text": "Refactor the synthetic parser"}]}},
        {**base, "type": "assistant", "timestamp": "2026-11-01T10:05:00.000Z",
         "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}},
        {"type": "custom-title", "customTitle": "Parser refactor", "sessionId": session_id},
        {"type": "last-prompt", "sessionId": session_id},
    ]
    path = directory / f"{session_id}.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    return path


def test_claude_reader_reads_id_cwd_preview_title_and_activity(tmp_path: Path) -> None:
    path = _write_claude_session(tmp_path, "/work/synthetic-app", _CLAUDE_ID)
    (path.parent / "memory").mkdir()
    (path.parent / "memory" / "MEMORY.md").write_text("not a session")
    (path.parent / _CLAUDE_ID).mkdir()
    (path.parent / _CLAUDE_ID / "subagents").mkdir()
    (path.parent / _CLAUDE_ID / "subagents" / "agent-1.jsonl").write_text("{}\n")

    records = list_sessions("claude", home=lambda: tmp_path)
    assert len(records) == 1
    record = records[0]
    assert (record.tool, record.session_id, record.cwd) == ("claude", _CLAUDE_ID, "/work/synthetic-app")
    assert record.summary == "Refactor the synthetic parser"
    assert record.title == "Parser refactor"
    assert record.last_activity.startswith("2026-11-01T10:05:00")
    assert record.first_activity.startswith("2026-11-01T10:00:0")
    assert record.activity_verified and not record.unavailable_reason
    assert find_sessions_for_cwd("/work/synthetic-app", tool="claude", home=lambda: tmp_path) == records


def test_claude_file_name_is_the_resume_id_and_slug_matching_cwd_wins(tmp_path: Path) -> None:
    other = "cccccccc-1111-4222-8333-dddddddddddd"
    records = [
        {"type": "user", "cwd": "/work/elsewhere", "sessionId": other, "timestamp": "2026-11-02T09:00:00Z",
         "message": {"role": "user", "content": "forked prompt"}},
        {"type": "user", "cwd": "/work/project", "sessionId": other, "timestamp": "2026-11-02T09:01:00Z",
         "message": {"role": "user", "content": "second"}},
    ]
    _write_claude_session(tmp_path, "/work/project", _CLAUDE_ID, records)
    (record,) = list_sessions("claude", home=lambda: tmp_path)
    assert record.session_id == _CLAUDE_ID          # not the in-file sessionId
    assert record.cwd == "/work/project"            # the cwd Claude looks the project up by


def test_claude_malformed_and_missing_stores_do_not_hide_other_tools(tmp_path: Path) -> None:
    assert list_sessions("claude", home=lambda: tmp_path) == []
    good = _write_claude_session(tmp_path, "/work/good", _CLAUDE_ID)
    bad_dir = good.parent.parent / "-work-bad"
    bad_dir.mkdir()
    (bad_dir / "dddddddd-1111-4222-8333-eeeeeeeeeeee.jsonl").write_bytes(b"\x00{not json\n" + b"[1,2]\n" * 3)
    (bad_dir / "not-a-uuid.jsonl").write_text("{}\n")
    _write_codex_rollout(tmp_path, "11111111-2222-4333-8444-555555555555", "/work/codex")

    records = list_sessions(home=lambda: tmp_path)
    by_tool = {r.tool for r in records}
    assert {"claude", "codex"} <= by_tool
    claude = {r.session_id: r for r in records if r.tool == "claude"}
    assert claude[_CLAUDE_ID].cwd == "/work/good"
    broken = claude["dddddddd-1111-4222-8333-eeeeeeeeeeee"]
    assert broken.cwd == "" and broken.unavailable_reason
    # The generic scanner must not re-report the same files under a second identity.
    assert all(r.store == str(tmp_path / ".claude/projects") for r in records if r.tool == "claude")


def test_claude_head_scan_is_bounded_for_large_files(tmp_path: Path) -> None:
    filler = {"type": "attachment", "cwd": "/work/big", "timestamp": "2026-11-03T00:00:00Z", "pad": "x" * 2000}
    records = [filler] * 1000 + [
        {"type": "user", "cwd": "/work/big", "timestamp": "2026-11-03T01:00:00Z",
         "message": {"role": "user", "content": "late prompt"}},
    ]
    _write_claude_session(tmp_path, "/work/big", _CLAUDE_ID, records)
    (record,) = list_sessions("claude", home=lambda: tmp_path)
    assert record.cwd == "/work/big"
    assert record.last_activity.startswith("2026-11-03T01:00:00")
    assert record.record_count <= 2000


def test_find_sessions_for_cwd_cache_expires_instead_of_serving_stale_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A session below an unchanged home mtime becomes visible after the TTL."""
    from termrecall import sessions

    sessions._SESSION_CACHE.clear()
    (tmp_path / ".codex/sessions/2026/08/20").mkdir(parents=True)
    clock = [1000.0]
    monkeypatch.setattr(sessions._time, "monotonic", lambda: clock[0])
    assert find_sessions_for_cwd("/srv/app", home=lambda: tmp_path) == []
    _write_codex_rollout(tmp_path, "01a014ef-679a-7e53-9129-decaba38336f", "/srv/app")
    clock[0] += 1.0  # One restore reuses the scan while it is still fresh.
    assert find_sessions_for_cwd("/srv/app", home=lambda: tmp_path) == []
    clock[0] += sessions._SESSION_CACHE_TTL
    assert [r.session_id for r in find_sessions_for_cwd("/srv/app", home=lambda: tmp_path)] == [
        "01a014ef-679a-7e53-9129-decaba38336f"
    ]


def test_concurrent_session_cache_readers_share_one_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from termrecall import sessions

    entered = Event()
    second_reader = Event()
    second_scan = Event()
    release = Event()
    calls = []

    def scan(**_):
        calls.append(None)
        if len(calls) == 1:
            entered.set()
            assert release.wait(5)
        else:
            second_scan.set()
        return []

    def read():
        second_reader.set()
        return sessions._list_sessions_cached(tmp_path)

    monkeypatch.setattr(sessions, "list_sessions", scan)
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(sessions._list_sessions_cached, tmp_path)
        try:
            assert entered.wait(5)
            second = pool.submit(read)
            assert second_reader.wait(5)
            assert not second_scan.wait(0.2)
        finally:
            release.set()
        assert first.result() == second.result() == []
    assert len(calls) == 1
