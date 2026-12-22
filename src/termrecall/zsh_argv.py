# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact argv verification for a captured Zsh command.

Zsh expands far more than a POSIX tokenizer does.  Brace expansion, tilde
expansion, ``=cmd`` equals expansion, globs, ``#`` comments, ``!`` history
references and parameter expansion all change the words a line executes
with, and ``preexec`` only ever sees the line *as typed*.  A captured Zsh
command may therefore only be replayed when the argv the shell itself
derived agrees with an independent literal tokenization of that same text.

Both sides must agree exactly, element by element, including empty
arguments and arguments containing spaces.  Anything the scanner cannot
prove literal is refused rather than guessed: an ambiguous capture is not
an argv, and a replay that invents words would run something the user
never reviewed.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from termrecall.model import MAX_ARGV_ITEMS, MAX_COMMAND_CHARS

__all__ = [
    "MAX_ARGV_ITEMS",
    "REVIEWABLE_ARGV_WORD_RE",
    "ZshArgvError",
    "literal_argv",
    "reviewable_argv",
    "verify_zsh_argv",
]

# A reviewed replay preview may only show words built from these characters.
# An empty word is allowed: an empty argument must survive review too.
REVIEWABLE_ARGV_WORD_RE = re.compile(r"^[A-Za-z0-9 ./_+-]*$")
MAX_REVIEWABLE_WORD_CHARS = 160


class ZshArgvError(ValueError):
    """The recorded argv cannot be proven to be the argv Zsh executed."""


# Characters that make an unquoted Zsh word expand, glob, comment, or
# otherwise stop being the literal word the text appears to spell.
_UNQUOTED_TRIGGERS = frozenset("$`*?[]{}~=^#!<>|&;()\n")
# Inside double quotes only parameter/command substitution and history
# expansion still reach the shell.
_DOUBLE_QUOTED_TRIGGERS = frozenset("$`!\n")
# A backslash escape that would still hand the shell an operator.
_ESCAPED_OPERATORS = frozenset(";&|<>()\n")
# Inside double quotes a backslash only escapes these; before anything else
# it stays a literal backslash.
_DOUBLE_QUOTED_ESCAPES = frozenset('$`"\\')
_WORD_SEPARATORS = frozenset(" \t")


def _is_control(character: str) -> bool:
    return ord(character) < 0x20 or ord(character) == 0x7F


def _text_has_forbidden_control(text: str) -> bool:
    # A tab is a legal word separator in typed text; every other control
    # character means the frame could not have carried this line faithfully.
    return any(character != "\t" and _is_control(character) for character in text)


def literal_argv(text: str) -> tuple[str, ...]:
    """Tokenize ``text`` as Zsh would, refusing every expansion construct.

    Raises :class:`ZshArgvError` when the text contains anything whose
    executed words cannot be derived from the text alone.
    """
    if not isinstance(text, str):
        raise ZshArgvError("command text must be a string")
    if not text:
        raise ZshArgvError("empty command text")
    if _text_has_forbidden_control(text):
        raise ZshArgvError("command text contains control characters")

    tokens: list[str] = []
    current: list[str] = []
    started = False
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character in _WORD_SEPARATORS:
            if started:
                tokens.append("".join(current))
                current = []
                started = False
            index += 1
            continue
        if character == "\\":
            if index + 1 >= length:
                raise ZshArgvError("trailing backslash")
            following = text[index + 1]
            if following in _ESCAPED_OPERATORS:
                raise ZshArgvError("escaped shell operator")
            current.append(following)
            started = True
            index += 2
            continue
        if character == "'":
            end = text.find("'", index + 1)
            if end == -1:
                raise ZshArgvError("unterminated single quote")
            current.append(text[index + 1:end])
            started = True
            index = end + 1
            continue
        if character == '"':
            started = True
            index += 1
            while True:
                if index >= length:
                    raise ZshArgvError("unterminated double quote")
                inner = text[index]
                if inner == '"':
                    index += 1
                    break
                if inner in _DOUBLE_QUOTED_TRIGGERS:
                    raise ZshArgvError("expansion inside double quotes")
                if inner == "\\":
                    if index + 1 >= length:
                        raise ZshArgvError("trailing backslash")
                    following = text[index + 1]
                    if following == "\n":
                        raise ZshArgvError("escaped newline inside double quotes")
                    if following in _DOUBLE_QUOTED_ESCAPES:
                        current.append(following)
                        index += 2
                        continue
                    current.append("\\")
                    index += 1
                    continue
                current.append(inner)
                index += 1
            continue
        if character in _UNQUOTED_TRIGGERS:
            raise ZshArgvError(f"unquoted {character!r} is not a literal word")
        current.append(character)
        started = True
        index += 1
    if started:
        tokens.append("".join(current))
    if not tokens:
        raise ZshArgvError("command text has no words")
    return tuple(tokens)


def verify_zsh_argv(text: str, argv: Sequence[str]) -> tuple[str, ...]:
    """Return ``argv`` only when it provably matches the captured ``text``.

    ``argv`` is the word list the capturing shell derived for ``text``.  The
    call succeeds only when an independent literal tokenization of ``text``
    produces exactly the same words, so the replayed argv cannot silently
    differ from what the user typed and reviewed.
    """
    if isinstance(argv, (str, bytes, bytearray)):
        raise ZshArgvError("argv must be a sequence of words")
    recorded = tuple(argv)
    if not recorded:
        raise ZshArgvError("recorded argv is empty")
    if len(recorded) > MAX_ARGV_ITEMS:
        raise ZshArgvError("recorded argv has too many words")
    for word in recorded:
        if not isinstance(word, str):
            raise ZshArgvError("argv words must be strings")
        if len(word) > MAX_COMMAND_CHARS:
            raise ZshArgvError("argv word exceeds the replay length limit")
        if any(_is_control(character) for character in word):
            raise ZshArgvError("argv word contains control characters")
    if not recorded[0]:
        raise ZshArgvError("argv executable word is empty")
    if literal_argv(text) != recorded:
        raise ZshArgvError("recorded argv does not match the captured text")
    return recorded


def reviewable_argv(argv: Sequence[str]) -> tuple[str, ...] | None:
    """Return ``argv`` when every word may be shown in a restore preview.

    A verified argv is still not reviewable when a word cannot be displayed
    under the bounded display policy; such a command is never offered for
    replay, because the user could not have reviewed what would run.
    """
    words = tuple(argv)
    if not words:
        return None
    for word in words:
        if len(word) > MAX_REVIEWABLE_WORD_CHARS:
            return None
        if REVIEWABLE_ARGV_WORD_RE.fullmatch(word) is None:
            return None
    return words
