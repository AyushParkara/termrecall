# SPDX-License-Identifier: GPL-3.0-or-later
"""Version-compatibility helpers for durable TermRecall state documents.

Every durable document is decoded by a strict reader that rejects unknown
keys.  That is the correct default for a file this build writes, but it makes
a harmless field added by another build indistinguishable from corruption:
the record is dropped, or the file is refused, and the user's state becomes
unreadable for no good reason.

This module separates the two questions:

* :func:`strip_unknown_fields` returns a copy of a document with every key
  this build does not understand removed, plus the paths of the removed keys.
  The strict reader can then decode the copy, so an unknown-but-harmless field
  never destroys the record.
* A document that had unknown fields removed must never be written back.  The
  caller treats such a document as read-only and refuses to rewrite, truncate,
  or delete it, so no field is ever dropped on disk by this build.

The context table below mirrors the strict readers in
:mod:`termrecall.model`, :mod:`termrecall.store`,
:mod:`termrecall.agent_snapshot`, :mod:`termrecall.t3_bookmarks`, and
:mod:`termrecall.cli`.  ``tests/test_state_version_compatibility.py`` pins the
table against the real decoders so the two cannot drift apart silently.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# context -> (known keys, {key: ("node" | "list", child context)})
# "node"  : the value is an object decoded by the child context
# "list"  : the value is an array whose elements are decoded by the child context
# A key absent from the child table is opaque: its value is never descended into.
_CONTEXTS: dict[str, tuple[frozenset[str], dict[str, tuple[str, str]]]] = {
    "snapshot": (
        frozenset({"schema_version", "generation", "captured_at", "shells"}),
        {"shells": ("list", "shell")},
    ),
    "shell": (
        frozenset({
            "shell_id", "identity", "adapter", "cwd", "last_sequence", "command",
            "termination", "pi_binding", "placement", "codex_binding", "omp_binding",
            "shell_kind", "title", "profile",
        }),
        {
            "identity": ("node", "identity"),
            "command": ("node", "command"),
            "pi_binding": ("node", "binding"),
            "codex_binding": ("node", "binding"),
            "omp_binding": ("node", "binding"),
            "placement": ("node", "placement"),
        },
    ),
    "identity": (frozenset({"boot_id", "pid", "start_time"}), {}),
    "command": (frozenset({"sequence", "display", "executable", "disposition", "active", "argv"}), {}),
    "placement": (frozenset({"window_id", "tab_index"}), {}),
    "binding": (frozenset({"session_id", "session_file"}), {}),
    "recovery": (
        frozenset({
            "schema_version", "workspace_id", "source_generation", "created_at",
            "items", "attempts", "completed_item_ids",
        }),
        {"items": ("list", "recovery item"), "attempts": ("list", "restore attempt")},
    ),
    "recovery item": (frozenset({"item_id", "shell", "reason"}), {"shell": ("node", "shell")}),
    "restore attempt": (
        frozenset({
            "attempt_id", "workspace_id", "selected_item_ids", "approved_item_ids",
            "outcomes", "resume_choices", "pending", "fallback",
        }),
        {"outcomes": ("list", "outcome")},
    ),
    "outcome": (frozenset({"item_id", "kind", "message"}), {}),
    "tombstone": (frozenset({"schema_version", "workspace_id", "disposition", "timestamp"}), {}),
    "resolved shell": (frozenset({"schema_version", "resolved"}), {}),
    "agent observation": (
        frozenset({"version", "boot_id", "observed_at", "rows", "tty_rows"}),
        {},
    ),
    "bookmarks": (frozenset({"version", "bookmarks"}), {"bookmarks": ("list", "bookmark")}),
    "bookmark": (frozenset({"url", "title"}), {}),
    "chooser config": (frozenset({"schema_version", "login_chooser_enabled"}), {}),
}

# The agent observation reader validates nested rows and TTY members strictly
# on purpose (see tests/test_agent_snapshot.py), so only its top level is
# described here.  Unknown fields inside those rows still refuse the file.
_TOP_LEVEL_ONLY = frozenset({"agent observation"})


class UnknownContext(KeyError):
    """A caller asked about a document shape this module does not describe."""


def known_contexts() -> tuple[str, ...]:
    return tuple(sorted(_CONTEXTS))


def known_keys(context: str) -> frozenset[str]:
    return _context(context)[0]


def _context(context: str) -> tuple[frozenset[str], dict[str, tuple[str, str]]]:
    try:
        return _CONTEXTS[context]
    except KeyError as exc:  # pragma: no cover - programming error
        raise UnknownContext(context) from exc


def _walk(
    value: Any,
    context: str,
    path: tuple[object, ...],
    removed: list[tuple[tuple[object, ...], object]],
) -> Any:
    keys, children = _context(context)
    if not isinstance(value, Mapping):
        return value
    result: dict[str, Any] = {}
    for key, item in value.items():
        if not isinstance(key, str) or key not in keys:
            # A non-string key cannot be a field this build wrote; the strict
            # reader rejects it, so keep it out of the decodable copy but
            # record it so the document is treated as read-only.
            removed.append((path + (key,), item))
            continue
        child = children.get(key)
        if child is None or context in _TOP_LEVEL_ONLY:
            result[key] = item
        elif child[0] == "node":
            result[key] = _walk(item, child[1], path + (key,), removed)
        else:
            if isinstance(item, list):
                result[key] = [
                    _walk(element, child[1], path + (key, index), removed)
                    for index, element in enumerate(item)
                ]
            else:
                result[key] = item
    return result


def strip_unknown_fields(
    payload: Mapping[str, object], context: str,
) -> tuple[dict[str, object], tuple[str, ...]]:
    """Return ``(decodable copy, dotted paths of every removed key)``.

    The input is never mutated.  Values whose shape the strict reader will
    reject anyway (a scalar where an object belongs) are passed through
    unchanged so the reader still produces its own explicit error.
    """
    removed: list[tuple[tuple[object, ...], object]] = []
    cleaned = _walk(payload, context, (), removed)
    return cleaned, tuple(_format(path) for path, _ in removed)


def unknown_field_paths(payload: Mapping[str, object], context: str) -> tuple[str, ...]:
    """Return the dotted paths of keys this build does not understand."""
    return strip_unknown_fields(payload, context)[1]


def _format(path: tuple[object, ...]) -> str:
    text = ""
    for element in path:
        if isinstance(element, int):
            text += f"[{element}]"
        elif text:
            text += f".{element}"
        else:
            text = str(element)
    return text
