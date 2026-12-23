# SPDX-License-Identifier: GPL-3.0-or-later
"""Parse the exact thread identity from T3 Code's Copy thread link."""

from dataclasses import dataclass
import re
from urllib.parse import quote

_THREAD_LINK_PREFIX = "https://app.t3.codes/threads/"
# Real T3 thread ids carry ':' and '%', so a Copy thread link percent-encodes
# them. The decoded identifier may therefore hold those two characters, and
# nothing else that could change the meaning of the link.
_IDENTIFIER = re.compile(r"[A-Za-z0-9._~:%-]{1,512}", re.ASCII)
_MAX_IDENTIFIER_LENGTH = 512
# An encoded identifier is at most three characters per decoded character.
_MAX_LINK_LENGTH = len(_THREAD_LINK_PREFIX) + 2 * (3 * _MAX_IDENTIFIER_LENGTH) + 1
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")


def is_thread_identifier(value: object) -> bool:
    """Return whether a decoded identifier is exactly representable."""
    return (
        isinstance(value, str)
        and _IDENTIFIER.fullmatch(value) is not None
        and value not in (".", "..")
    )


@dataclass(frozen=True, slots=True)
class T3ThreadReference:
    environment_id: str
    thread_id: str

    def __post_init__(self) -> None:
        for identifier in (self.environment_id, self.thread_id):
            if not is_thread_identifier(identifier):
                raise ValueError("Invalid T3 thread reference identifier")

    @property
    def url(self) -> str:
        """The canonical Copy thread link; re-parsing it yields this reference."""
        environment = quote(self.environment_id, safe="")
        thread = quote(self.thread_id, safe="")
        return f"{_THREAD_LINK_PREFIX}{environment}/{thread}"


def _decode_segment(segment: str) -> str:
    """Percent-decode exactly once, refusing malformed escapes."""
    if "%" not in segment:
        return segment
    parts: list[str] = []
    index = 0
    while True:
        position = segment.find("%", index)
        if position == -1:
            parts.append(segment[index:])
            break
        escape = segment[position : position + 3]
        if not _ESCAPE.fullmatch(escape):
            raise ValueError("Expected a T3 Code Copy thread URL")
        parts.append(segment[index:position])
        parts.append(chr(int(escape[1:], 16)))
        index = position + 3
    return "".join(parts)


def parse_t3_thread_link(link: str) -> T3ThreadReference:
    """Accept a plain Copy thread URL with bounded, unreserved ASCII IDs."""
    if len(link) > _MAX_LINK_LENGTH or not link.startswith(_THREAD_LINK_PREFIX):
        raise ValueError("Expected a T3 Code Copy thread URL")
    segments = link[len(_THREAD_LINK_PREFIX) :].split("/")
    if len(segments) != 2:
        raise ValueError("Expected a T3 Code Copy thread URL")
    try:
        environment_id = _decode_segment(segments[0])
        thread_id = _decode_segment(segments[1])
    except ValueError:
        raise ValueError("Expected a T3 Code Copy thread URL") from None
    return T3ThreadReference(environment_id, thread_id)
