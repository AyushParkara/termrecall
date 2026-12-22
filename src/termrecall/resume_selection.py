# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve opaque, per-tab historical choices against the local catalog."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from termrecall.adapters.resume import NATIVE_HISTORY_TOOLS
from termrecall.backends import RestoreCandidate, _candidate_from_record
from termrecall.sessions import SessionRecord, list_sessions, sort_records_by_activity


def resume_catalog(tool: str, cwd: Path, home: Path) -> dict[str, SessionRecord]:
    """Read matching metadata from the daemon's catalog without invoking an agent."""
    if tool not in NATIVE_HISTORY_TOOLS:
        return {}
    try:
        records = list_sessions(tool, home=lambda: home, env=os.environ, project=cwd)
    except (OSError, ValueError):
        return {}
    choices: dict[str, SessionRecord] = {}
    for record in sort_records_by_activity(records):
        if record.tool != tool or not record.cwd or Path(record.cwd) != cwd or record.unavailable_reason:
            continue
        identity = json.dumps([record.tool, record.store, record.session_id, record.source_path])
        token = hashlib.sha256(identity.encode()).hexdigest()[:32]
        choices[token] = record
    return choices


def resume_options(tool: str, cwd: Path, home: Path) -> dict[str, RestoreCandidate]:
    """Resolve eligible launch plans from the same catalog used for previews."""
    choices: dict[str, RestoreCandidate] = {}
    for token, record in resume_catalog(tool, cwd, home).items():
        candidate = _candidate_from_record(record, source="timestamp", home=home, env=os.environ)
        if candidate.resume_command:
            choices[token] = candidate
    return choices
