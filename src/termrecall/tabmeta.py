# SPDX-License-Identifier: GPL-3.0-or-later
"""Sanitising for terminal tab titles and profile names.

Titles come from the user's shell (via the capture hook) and are therefore
untrusted: they are shown in the picker and passed to a terminal launcher.
Both sanitisers are total functions that return a safe string or ``None``.
"""

from __future__ import annotations

import unicodedata

MAX_TITLE_CHARS = 64
MAX_PROFILE_CHARS = 48

# Format characters that can reorder or hide text (bidi overrides/isolates,
# zero-width characters, BOM). Category Cf is stripped as a whole below.
_STRIP_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def _clean(value: object, limit: int) -> str | None:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        return None
    if any(unicodedata.category(char) in _STRIP_CATEGORIES for char in value):
        return None
    return value


def sanitize_title(value: object) -> str | None:
    """Return a printable, single-line title of at most MAX_TITLE_CHARS, or None."""
    return _clean(value, MAX_TITLE_CHARS)


def sanitize_profile(value: object) -> str | None:
    """Return a printable profile name or UUID of at most MAX_PROFILE_CHARS, or None."""
    return _clean(value, MAX_PROFILE_CHARS)
